/**
 * rotate-app-login: the owner-run recovery for a compromised gateway login
 * (agentgate_app). One command:
 *
 *  1. ALTER ROLE agentgate_app NOLOGIN, so nobody can open a new session;
 *  2. ends every agentgate_app session (theirs and the gateway's) and waits
 *     until none is left;
 *  3. in one transaction: removes every session default stored on the login,
 *     for all databases (ALTER ROLE ... RESET ALL, and ... IN DATABASE <db>
 *     RESET ALL for each database that has one), sets statement_timeout and
 *     lock_timeout back to migration 007's values (5s / 3s), sets the new
 *     password and LOGIN again.
 *
 * The login can store session defaults on itself that act before any query
 * runs on a new session (local_preload_libraries makes every login fail,
 * idle_session_timeout ends a session as soon as it is idle), and they outlive
 * a plain password change. The gateway's own start-up clean-up
 * (src/db/roleSettings.ts) overrides the ones it knows of, as a best effort;
 * this command doesn't depend on knowing them. Ordering matters: the login
 * can change its own password and defaults, so step 3 runs only once no
 * session of it is left and none can start.
 *
 * The new password is the one in DATABASE_URL (the URL the restarted gateway
 * will use), or stdin with --password-stdin. It is sent to the server only as
 * a SCRAM-SHA-256 verifier, so it can't appear in the server log or in
 * pg_stat_statements, and it is never printed.
 *
 * Run as the database owner (DATABASE_ADMIN_URL, as for migrations), then
 * run recover-runs (a separate step: a failed recovery never undoes the
 * rotation), then restart every gateway instance with the new password.
 *
 *   rotate-app-login                    # new password from DATABASE_URL
 *   rotate-app-login --password-stdin   # new password from stdin
 *
 * Exit codes:
 *   0 — done
 *   1 — failed (the output says whether the login was left NOLOGIN; run it again)
 *   2 — usage or configuration error (nothing changed)
 */
import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Pool } from 'pg';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { pinnedConnection } from '../db/session';
import { TIMEOUT_DEFAULTS } from '../db/roleSettings';

export const APP_ROLE = 'agentgate_app';
export const USAGE = 'Usage: rotate-app-login [--password-stdin]\n' +
  'Needs DATABASE_ADMIN_URL (the database owner). The new password comes from DATABASE_URL, or stdin with --password-stdin.';

export const PASSWORD_MIN = 16;
export const PASSWORD_MAX = 1024;
const SCRAM_ITERATIONS = 4096;
const SCRAM_SALT_BYTES = 16;
const TERMINATE_WAIT_MS = 5_000;

export interface RotateArgs { passwordStdin: boolean }

export function parseRotateArgs(args: string[]): RotateArgs | { error: string } {
  let passwordStdin = false;
  for (const a of args) {
    if (a === '--password-stdin') passwordStdin = true;
    else return { error: `unknown argument: ${a.slice(0, 40)}` };
  }
  return { passwordStdin };
}

/**
 * Why `pw` can't be used, or null. Printable ASCII only: PostgreSQL normalises
 * other passwords (SASLprep) before hashing, and the verifier is computed here.
 */
export function passwordProblem(pw: string): string | null {
  if (pw.length < PASSWORD_MIN) return `the new password must be at least ${PASSWORD_MIN} characters`;
  if (pw.length > PASSWORD_MAX) return `the new password must be at most ${PASSWORD_MAX} characters`;
  for (let i = 0; i < pw.length; i++) {
    const c = pw.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return 'the new password must be printable ASCII without spaces';
  }
  return null;
}

/**
 * The new password, from stdin (--password-stdin; one trailing newline is
 * dropped) or from DATABASE_URL. DATABASE_URL, if set, must name APP_ROLE.
 */
export function newPassword(args: RotateArgs, env: NodeJS.ProcessEnv, stdin: string | null): { password: string } | { error: string } {
  let fromUrl: { user: string; password: string } | null = null;
  const url = env['DATABASE_URL'];
  if (url) {
    try {
      const u = new URL(url);
      fromUrl = { user: decodeURIComponent(u.username), password: decodeURIComponent(u.password) };
    } catch {
      return { error: 'DATABASE_URL is not a valid URL' };
    }
    if (fromUrl.user !== APP_ROLE) return { error: `DATABASE_URL must use the ${APP_ROLE} login` };
  }
  let password: string;
  if (args.passwordStdin) {
    if (stdin === null) return { error: '--password-stdin: nothing on stdin' };
    password = stdin.endsWith('\r\n') ? stdin.slice(0, -2) : stdin.endsWith('\n') ? stdin.slice(0, -1) : stdin;
  } else {
    if (!fromUrl) return { error: 'DATABASE_URL is not set (or pass --password-stdin)' };
    if (fromUrl.password === '') return { error: 'DATABASE_URL has no password' };
    password = fromUrl.password;
  }
  const problem = passwordProblem(password);
  return problem ? { error: problem } : { password };
}

/** A SCRAM-SHA-256 verifier in PostgreSQL's stored form (RFC 5802 / RFC 7677). */
export function scramVerifier(password: string, salt: Buffer = randomBytes(SCRAM_SALT_BYTES), iterations = SCRAM_ITERATIONS): string {
  const salted = pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256');
  const clientKey = createHmac('sha256', salted).update('Client Key').digest();
  const storedKey = createHash('sha256').update(clientKey).digest();
  const serverKey = createHmac('sha256', salted).update('Server Key').digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${storedKey.toString('base64')}:${serverKey.toString('base64')}`;
}

export interface RotateReport {
  role: string;
  password_changed: true;
  /** Settings removed, as "<database>:<name>" ("*" = every database). Names only. */
  settings_removed: string[];
  timeouts: Record<'statement_timeout' | 'lock_timeout', string>;
  sessions_ended: number;
  /** Prepared transactions owned by the login (they outlive sessions; see docs/operations.md). */
  prepared_transactions: number;
  next: string;
}

/** Thrown with `stage` so the caller can say what state the login was left in. */
export class RotateError extends Error {
  constructor(readonly stage: 'check' | 'nologin' | 'sessions' | 'reset', message: string) { super(message); }
}

/**
 * The testable core. `pool` is a pool on DATABASE_ADMIN_URL (max 1 is enough).
 * The password is used only to build the verifier.
 */
export async function rotateAppLogin(pool: Pool, password: string): Promise<RotateReport> {
  const verifier = scramVerifier(password);
  const q = (sql: string, params: unknown[] = []) => pool.query(sql, params);

  const who = await q(
    `SELECT current_user AS me, (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = $1) AS oid`, [APP_ROLE]);
  if (who.rows[0].me === APP_ROLE) throw new RotateError('check', `DATABASE_ADMIN_URL must not use the ${APP_ROLE} login`);
  if (who.rows[0].oid === null) throw new RotateError('check', `role ${APP_ROLE} does not exist`);

  // 1. No new sessions.
  try {
    await q(`ALTER ROLE ${APP_ROLE} NOLOGIN`);
  } catch (err) {
    throw new RotateError('check', `could not change ${APP_ROLE}: ${safeMessage(err)}`);
  }

  // 2. End every existing one, and wait until none is left.
  let ended = 0;
  try {
    const deadline = performance.now() + 3 * TERMINATE_WAIT_MS;
    for (;;) {
      const { rows } = await q(
        `SELECT count(*)::int AS n, count(*) FILTER (WHERE pg_catalog.pg_terminate_backend(a.pid, $2))::int AS ended
           FROM pg_catalog.pg_stat_activity a
          WHERE a.usesysid = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = $1)`,
        [APP_ROLE, TERMINATE_WAIT_MS]);
      ended += rows[0].ended as number;
      if (rows[0].n === 0) break;
      if (performance.now() > deadline) throw new Error(`${rows[0].n as number} session(s) did not end`);
    }
  } catch (err) {
    throw new RotateError('sessions', safeMessage(err));
  }

  // 3. Nothing of the login runs now: reset its defaults everywhere, then the password and LOGIN.
  let removed: string[];
  try {
    removed = await withClient(pool, async c => {
      await c.query('BEGIN');
      try {
        const { rows } = await c.query<{ db: string | null; setdatabase: number; entry: string }>(
          `SELECT d.datname AS db, s.setdatabase::int AS setdatabase, unnest(s.setconfig) AS entry
             FROM pg_catalog.pg_db_role_setting s LEFT JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase
            WHERE s.setrole = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = $1)`, [APP_ROLE]);
        const out: string[] = [];
        const databases = new Set<string>();
        for (const r of rows) {
          const name = r.entry.split('=', 1)[0]!.toLowerCase().slice(0, 64);
          const global = r.setdatabase === 0;
          if (!global && r.db !== null) databases.add(r.db);
          if (global && (name === 'statement_timeout' || name === 'lock_timeout')) continue;
          out.push(`${global ? '*' : (r.db ?? '?').slice(0, 64)}:${name}`);
        }
        await c.query(`ALTER ROLE ${APP_ROLE} RESET ALL`);
        for (const db of databases) await c.query(`ALTER ROLE ${APP_ROLE} IN DATABASE ${c.escapeIdentifier(db)} RESET ALL`);
        for (const [name, value] of Object.entries(TIMEOUT_DEFAULTS)) {
          await c.query(`ALTER ROLE ${APP_ROLE} SET ${name} = ${c.escapeLiteral(value)}`);
        }
        await c.query(`ALTER ROLE ${APP_ROLE} LOGIN PASSWORD ${c.escapeLiteral(verifier)}`);
        // What is stored now is exactly the two timeouts, for every database.
        const { rows: left } = await c.query<{ e: string }>(
          `SELECT s.setdatabase::text || ':' || unnest(s.setconfig) AS e FROM pg_catalog.pg_db_role_setting s
            WHERE s.setrole = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = $1)`, [APP_ROLE]);
        const expected = Object.entries(TIMEOUT_DEFAULTS).map(([n, v]) => `0:${n}=${v}`).sort();
        if (JSON.stringify(left.map(r => r.e).sort()) !== JSON.stringify(expected)) {
          throw new Error('stored settings are not the expected ones after the reset');
        }
        await c.query('COMMIT');
        return out.sort();
      } catch (err) {
        await c.query('ROLLBACK').catch(() => undefined);
        throw err;
      }
    });
  } catch (err) {
    throw new RotateError('reset', safeMessage(err));
  }

  const { rows: px } = await q(
    `SELECT count(*)::int AS n FROM pg_catalog.pg_prepared_xacts WHERE owner = $1`, [APP_ROLE]);

  return {
    role: APP_ROLE,
    password_changed: true,
    settings_removed: removed,
    timeouts: { ...TIMEOUT_DEFAULTS },
    sessions_ended: ended,
    prepared_transactions: px[0].n as number,
    next: 'keep every gateway instance stopped; run recover-runs (dry run, then --apply) as the database owner; then restart every gateway instance with the new password in DATABASE_URL',
  };
}

/** An error's message, with nothing that could quote the verifier. */
function safeMessage(err: unknown): string {
  const m = String((err as Error)?.message ?? err).slice(0, 300);
  return m.includes('SCRAM-SHA-256$') ? 'database error' : m;
}

async function readStdin(): Promise<string | null> {
  if (process.stdin.isTTY) return null;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const b = chunk as Buffer;
    size += b.length;
    if (size > PASSWORD_MAX * 4) return null;
    chunks.push(b);
  }
  return chunks.length === 0 ? null : Buffer.concat(chunks).toString('utf8');
}

async function main(): Promise<number> {
  const args = parseRotateArgs(process.argv.slice(2));
  if ('error' in args) { process.stderr.write(`${args.error}\n${USAGE}\n`); return 2; }
  const adminUrl = process.env['DATABASE_ADMIN_URL'];
  if (!adminUrl) { process.stderr.write(`DATABASE_ADMIN_URL is not set\n${USAGE}\n`); return 2; }
  const pw = newPassword(args, process.env, args.passwordStdin ? await readStdin() : null);
  if ('error' in pw) { process.stderr.write(`${pw.error}\n`); return 2; }

  const pool = new Pool({ ...pinnedConnection(adminUrl), max: 1, ...CLI_POOL_OPTIONS });
  pool.on('error', () => { /* the next query reports it */ });
  try {
    const report = await rotateAppLogin(pool, pw.password);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (report.prepared_transactions > 0) {
      process.stderr.write(`warning: ${report.prepared_transactions} prepared transaction(s) owned by ${APP_ROLE}; see docs/operations.md\n`);
    }
    return 0;
  } catch (err) {
    const stage = err instanceof RotateError ? err.stage : 'check';
    const left = stage === 'check' ? 'nothing was changed' : `${APP_ROLE} is left NOLOGIN (the gateway can't connect); run the command again`;
    process.stdout.write(JSON.stringify({ ok: false, stage, error: safeMessage(err), state: left }, null, 2) + '\n');
    return 1;
  } finally {
    await pool.end().catch(() => undefined);
  }
}

if (require.main === module) {
  void main().then(code => process.exit(code));
}
