/**
 * manage-identity: create/rotate/commit/disable/list identities in db mode.
 *
 * Connects via DATABASE_ADMIN_URL (superuser). Reads TOKEN_HMAC_PEPPER for
 * token hashing; reads AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID for
 * chaining audit events in the same transaction as the identity change.
 *
 * TOKEN_HMAC_PEPPER rotation:
 *   Rotating the pepper invalidates ALL existing tokens immediately — there is no zero-downtime
 *   path in v0.1. Procedure:
 *     1. Stop the gateway.
 *     2. Set TOKEN_HMAC_PEPPER to the new value.
 *     3. For each identity: manage-identity rotate <id>, then manage-identity commit <id>.
 *        (This rehashes every token with the new pepper and promotes the new hash.)
 *     4. Start the gateway.
 *   A pepper key ring for gradual rotation without downtime is planned for a future version.
 *
 * Exit codes: 0 success, 1 identity/constraint error, 2 usage/config/connection error.
 */

import { randomBytes, createHmac } from 'node:crypto';
import { openSync, writeSync, closeSync } from 'node:fs';
import { userInfo } from 'node:os';
import { Pool } from 'pg';
import type { PoolClient } from 'pg';
import { CLI_POOL_OPTIONS, isUnavailableError, withClient } from '../db/pool';
import { pinnedConnection } from '../db/session';
import { ringProblem } from '../audit/keyRegistry';
import { schemaProblem } from '../db/sizeLimits';
import type { KeyRing } from '../config';
import { GENESIS_HASH, isoOrNull, UNREADABLE_TIME } from '../audit/chain';
import { appendAuditEvent } from '../audit/writer';

// ---------------------------------------------------------------------------
// Arg parsing
// ---------------------------------------------------------------------------

type Command =
  | { cmd: 'create'; id: string; role: 'agent' | 'approver'; displayName?: string; tokenFile?: string }
  | { cmd: 'rotate'; id: string; tokenFile?: string }
  | { cmd: 'commit'; id: string }
  | { cmd: 'disable'; id: string }
  | { cmd: 'list' };

function parseArgs(argv: string[]): Command | string {
  const args = argv.slice(2);
  if (args.length === 0) return usage();
  const cmd = args[0];

  if (cmd === 'list') {
    if (args.length !== 1) return 'list takes no arguments';
    return { cmd: 'list' };
  }

  if (cmd === 'create') {
    if (args.length < 2) return 'create requires <id>';
    const id = args[1];
    if (!id) return 'create requires <id>';
    let role: 'agent' | 'approver' | null = null;
    let displayName: string | undefined;
    let tokenFile: string | undefined;
    for (let i = 2; i < args.length; i++) {
      if (args[i] === '--role' && i + 1 < args.length) {
        const r = args[++i];
        if (r !== 'agent' && r !== 'approver') return `--role must be 'agent' or 'approver'`;
        role = r;
      } else if (args[i] === '--display-name' && i + 1 < args.length) {
        displayName = args[++i];
      } else if (args[i] === '--token-file' && i + 1 < args.length) {
        tokenFile = args[++i];
      } else {
        return `unknown argument: ${args[i]}`;
      }
    }
    if (!role) return 'create requires --role <agent|approver>';
    return { cmd: 'create', id, role, displayName, tokenFile };
  }

  if (cmd === 'rotate') {
    if (args.length < 2) return 'rotate requires <id>';
    const id = args[1];
    if (!id) return 'rotate requires <id>';
    let tokenFile: string | undefined;
    for (let i = 2; i < args.length; i++) {
      if (args[i] === '--token-file' && i + 1 < args.length) {
        tokenFile = args[++i];
      } else {
        return `unknown argument: ${args[i]}`;
      }
    }
    return { cmd: 'rotate', id, tokenFile };
  }

  if (cmd === 'commit') {
    if (args.length !== 2) return 'commit requires exactly <id>';
    const id = args[1];
    if (!id) return 'commit requires <id>';
    return { cmd: 'commit', id };
  }

  if (cmd === 'disable') {
    if (args.length !== 2) return 'disable requires exactly <id>';
    const id = args[1];
    if (!id) return 'disable requires <id>';
    return { cmd: 'disable', id };
  }

  return `unknown command: ${cmd}`;
}

function usage(): string {
  return [
    'Usage:',
    '  manage-identity create <id> --role <agent|approver> [--display-name <name>] [--token-file <path>]',
    '  manage-identity rotate <id> [--token-file <path>]',
    '  manage-identity commit <id>',
    '  manage-identity disable <id>',
    '  manage-identity list',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Env loading
// ---------------------------------------------------------------------------

function loadPepper(): string | null {
  const v = (process.env['TOKEN_HMAC_PEPPER'] ?? '').trim();
  return v.length >= 32 ? v : null;
}

function loadKeyRing(): KeyRing<string> | string {
  const keysStr = (process.env['AUDIT_HMAC_KEYS'] ?? '').trim();
  const activeId = (process.env['AUDIT_HMAC_ACTIVE_KEY_ID'] ?? '').trim();
  if (!keysStr || !activeId) return 'AUDIT_HMAC_KEYS and AUDIT_HMAC_ACTIVE_KEY_ID must be set';
  const keys = new Map<string, string>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) return `AUDIT_HMAC_KEYS: malformed entry`;
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1);
    if (raw.length < 32) return `AUDIT_HMAC_KEYS: key '${id}' must be >= 32 chars`;
    keys.set(id, raw);
  }
  if (!keys.has(activeId)) return `AUDIT_HMAC_ACTIVE_KEY_ID '${activeId}' not in AUDIT_HMAC_KEYS`;
  return { keys, activeKeyId: activeId };
}

// ---------------------------------------------------------------------------
// Token generation + hashing
// ---------------------------------------------------------------------------

function generateToken(): string {
  return randomBytes(32).toString('hex'); // 64-char hex; passes as Bearer token
}

function hashToken(pepper: string, token: string): Buffer {
  return createHmac('sha256', pepper).update(token).digest();
}

// ---------------------------------------------------------------------------
// Token output (print once; never logged)
// ---------------------------------------------------------------------------

function outputToken(token: string, tokenFile?: string): void {
  if (tokenFile) {
    // Create with mode 0600, fail if exists (wx flag prevents overwrite)
    let fd: number;
    try {
      fd = openSync(tokenFile, 'wx', 0o600);
    } catch (err) {
      throw new Error(`cannot create token file '${tokenFile}': ${(err as Error).message}`);
    }
    try {
      writeSync(fd, token + '\n');
    } finally {
      closeSync(fd);
    }
    process.stdout.write(`Token written to: ${tokenFile}\n`);
    process.stdout.write('Keep this file secret and delete it after recording the token.\n');
  } else {
    process.stdout.write(`\nNEW TOKEN (shown once — copy it now):\n${token}\n\n`);
    process.stdout.write('TIP: use --token-file <path> next time to avoid terminal exposure.\n');
  }
}

// ---------------------------------------------------------------------------
// OS actor name (for audit metadata "by" field)
// ---------------------------------------------------------------------------

function osUser(): string {
  try { return userInfo().username; } catch { return 'unknown'; }
}

// ---------------------------------------------------------------------------
// Identity operations (each runs in its own transaction)
// ---------------------------------------------------------------------------

async function withTx<T>(client: PoolClient, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  await client.query('BEGIN');
  try {
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  }
}

async function cmdCreate(
  client: PoolClient,
  id: string,
  role: 'agent' | 'approver',
  pepper: string,
  keyRing: KeyRing<string>,
  displayName?: string,
  tokenFile?: string,
): Promise<void> {
  const token = generateToken();
  const hash = hashToken(pepper, token);

  await withTx(client, async (c) => {
    await c.query(
      `INSERT INTO identities (id, role, token_hash, display_name)
       VALUES ($1, $2, $3, $4)`,
      [id, role, hash, displayName ?? null],
    );
    await appendAuditEvent(c, {
      actionRunId: null,
      eventType: 'identity_created',
      actorId: id,
      toolName: 'manage-identity',
      payloadHash: GENESIS_HASH,
      metadata: { identity_id: id, role, by: osUser() },
    }, keyRing);
  });

  outputToken(token, tokenFile);
  process.stdout.write(`Identity '${id}' (${role}) created.\n`);
}

async function cmdRotate(
  client: PoolClient,
  id: string,
  pepper: string,
  keyRing: KeyRing<string>,
  tokenFile?: string,
): Promise<void> {
  const token = generateToken();
  const hash = hashToken(pepper, token);

  await withTx(client, async (c) => {
    const { rowCount } = await c.query(
      `UPDATE identities
          SET token_next_hash = $2
        WHERE id = $1
          AND disabled_at IS NULL
          AND token_next_hash IS NULL`,
      [id, hash],
    );
    if (!rowCount) {
      throw new IdentityOpError(
        `identity '${id}' not found, is disabled, or already has a pending rotation`,
      );
    }
    // Fetch role for audit metadata
    const { rows } = await c.query<{ role: string }>('SELECT role FROM identities WHERE id = $1', [id]);
    await appendAuditEvent(c, {
      actionRunId: null,
      eventType: 'identity_rotated',
      actorId: id,
      toolName: 'manage-identity',
      payloadHash: GENESIS_HASH,
      metadata: { identity_id: id, role: rows[0]?.role ?? 'unknown', by: osUser() },
    }, keyRing);
  });

  outputToken(token, tokenFile);
  process.stdout.write(`Identity '${id}' rotation staged. Run 'commit ${id}' to activate the new token.\n`);
}

async function cmdCommit(
  client: PoolClient,
  id: string,
  keyRing: KeyRing<string>,
): Promise<void> {
  await withTx(client, async (c) => {
    // Read current state to fetch role and verify rotation is pending
    const { rows } = await c.query<{ role: string; token_next_hash: Buffer | null }>(
      `SELECT role, token_next_hash FROM identities WHERE id = $1 AND disabled_at IS NULL FOR UPDATE`,
      [id],
    );
    if (rows.length === 0) throw new IdentityOpError(`identity '${id}' not found or is disabled`);
    const commitRow = rows[0]!;
    if (commitRow.token_next_hash === null) throw new IdentityOpError(`identity '${id}' has no pending rotation`);
    const role = commitRow.role;

    // Trigger enforces: token_hash = old.token_next_hash AND token_next_hash = NULL
    await c.query(
      `UPDATE identities
          SET token_hash = token_next_hash, token_next_hash = NULL
        WHERE id = $1`,
      [id],
    );
    await appendAuditEvent(c, {
      actionRunId: null,
      eventType: 'identity_committed',
      actorId: id,
      toolName: 'manage-identity',
      payloadHash: GENESIS_HASH,
      metadata: { identity_id: id, role, by: osUser() },
    }, keyRing);
  });

  process.stdout.write(`Identity '${id}' rotation committed. New token is now active.\n`);
}

async function cmdDisable(
  client: PoolClient,
  id: string,
  keyRing: KeyRing<string>,
): Promise<void> {
  await withTx(client, async (c) => {
    const { rows } = await c.query<{ role: string }>(
      `SELECT role FROM identities WHERE id = $1 AND disabled_at IS NULL FOR UPDATE`,
      [id],
    );
    if (rows.length === 0) throw new IdentityOpError(`identity '${id}' not found or already disabled`);
    const role = rows[0]!.role;

    await c.query(
      `UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1`,
      [id],
    );
    await appendAuditEvent(c, {
      actionRunId: null,
      eventType: 'identity_disabled',
      actorId: id,
      toolName: 'manage-identity',
      payloadHash: GENESIS_HASH,
      metadata: { identity_id: id, role, by: osUser() },
    }, keyRing);
  });

  process.stdout.write(`Identity '${id}' disabled.\n`);
}

async function cmdList(client: PoolClient): Promise<void> {
  const { rows } = await client.query<{
    id: string; role: string; display_name: string | null;
    created_at: Date; disabled_at: Date | null; in_rotation: boolean;
  }>(
    `SELECT id, role, display_name, created_at, disabled_at,
            (token_next_hash IS NOT NULL) AS in_rotation
       FROM identities
      ORDER BY created_at, id`,
  );
  if (rows.length === 0) {
    process.stdout.write('No identities found.\n');
    return;
  }
  for (const row of rows) {
    // A stored time JavaScript can't represent is printed as such, never thrown on.
    const status = row.disabled_at !== null
      ? `disabled ${isoOrNull(row.disabled_at) ?? UNREADABLE_TIME}`
      : row.in_rotation ? 'active (rotation pending)' : 'active';
    const name = row.display_name ? ` (${row.display_name})` : '';
    process.stdout.write(`${row.id}${name}  role=${row.role}  ${status}  created=${isoOrNull(row.created_at) ?? UNREADABLE_TIME}\n`);
  }
}

// ---------------------------------------------------------------------------
// Typed error for identity-level failures (exit 1, not 2)
// ---------------------------------------------------------------------------

class IdentityOpError extends Error {
  constructor(msg: string) { super(msg); this.name = 'IdentityOpError'; }
}

/** Returns true for Postgres SQLSTATE class 23 (integrity constraint violations). */
function isConstraintError(err: unknown): boolean {
  if (err == null || typeof err !== 'object') return false;
  const code = (err as Record<string, unknown>)['code'];
  return typeof code === 'string' && code.startsWith('23');
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

/** The ring doesn't match the key registry's check values: refused, nothing done. */
class RingRefused extends Error {}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv);
  if (typeof parsed === 'string') {
    process.stderr.write(parsed + '\n');
    process.exit(2);
  }

  const dbUrl = (process.env['DATABASE_ADMIN_URL'] ?? '').trim();
  if (!dbUrl) { process.stderr.write('DATABASE_ADMIN_URL not set\n'); process.exit(2); }

  // For mutating operations, load token pepper and audit key ring
  const needsPepper = parsed.cmd === 'create' || parsed.cmd === 'rotate';
  const needsKeyRing = parsed.cmd !== 'list';

  let pepper: string | null = null;
  if (needsPepper) {
    pepper = loadPepper();
    if (!pepper) {
      process.stderr.write('TOKEN_HMAC_PEPPER must be set and >= 32 characters\n');
      process.exit(2);
    }
  }

  let keyRing: KeyRing<string> | null = null;
  if (needsKeyRing) {
    const kr = loadKeyRing();
    if (typeof kr === 'string') { process.stderr.write(kr + '\n'); process.exit(2); }
    keyRing = kr;
  }

  const pool = new Pool({ ...pinnedConnection(dbUrl), max: 1, ...CLI_POOL_OPTIONS });
  // A connection that dies while idle in the pool must not crash the CLI.
  pool.on('error', () => { /* ignore */ });
  let connected = false;
  try {
    await withClient(pool, async (client: PoolClient) => {
      connected = true;
      // A wrong value for a registered id would write identity events nothing can verify (migration 031).
      const problem = keyRing === null ? await schemaProblem(client) : await ringProblem(client, keyRing);
      if (problem !== null) throw new RingRefused(problem);
      switch (parsed.cmd) {
        case 'create':
          await cmdCreate(client, parsed.id, parsed.role, pepper!, keyRing!, parsed.displayName, parsed.tokenFile);
          break;
        case 'rotate':
          await cmdRotate(client, parsed.id, pepper!, keyRing!, parsed.tokenFile);
          break;
        case 'commit':
          await cmdCommit(client, parsed.id, keyRing!);
          break;
        case 'disable':
          await cmdDisable(client, parsed.id, keyRing!);
          break;
        case 'list':
          await cmdList(client);
          break;
      }
    });
  } catch (err) {
    await pool.end().catch(() => { /* ignore */ });
    if (!connected) {
      process.stderr.write(`Connection failed: ${(err as Error).message}\n`);
      process.exit(2);
      return;
    }
    if (err instanceof RingRefused) {
      process.stderr.write(`${err.message}\n`);
      process.exit(2);
      return;
    }
    if (err instanceof IdentityOpError || isConstraintError(err)) {
      process.stderr.write((err as Error).message + '\n');
      process.exit(1);
      return;
    }
    process.stderr.write(`Error: ${(err as Error).message}\n`);
    if (isUnavailableError(err)) {
      process.stderr.write('The database connection was lost, so the change may or may not have been applied. Run "list" to check.\n');
    }
    process.exit(2);
    return;
  }

  await pool.end();
}

if (require.main === module) {
  main().catch((err: unknown) => {
    process.stderr.write(`Fatal: ${(err as Error).message}\n`);
    process.exit(2);
  });
}
