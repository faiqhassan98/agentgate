/**
 * register-audit-keys: the owner-run step that tells the database which audit
 * key ids are genuine (migration 029, audit_key_registry).
 *
 * Registers every key id in the gateway's ring (AUDIT_HMAC_KEYS). Only ids
 * are sent and printed, never a key. Run it:
 *  - once after applying migration 029, with the gateway's ring (every key
 *    that signed events you keep);
 *  - when rotating the audit key: add the new key to the ring, run this, then
 *    make the new key active (docs/operations.md, "Rotating the audit key").
 *
 * --retire <id> marks one id retired (migration 030; the row stays). Gateways
 * then no longer need its key in the ring. Do it only once no retained event
 * needs the key: events under a retired id can't be checked once the key
 * leaves the ring (recover-runs refuses to remove a run whose proposed event
 * names one, unless --allow-retired-keys; an idempotent request whose earlier
 * event names one is refused with 409). The ring's active id can't be
 * retired, and a retired id stays retired.
 *
 * Run as the database owner (DATABASE_ADMIN_URL); the gateway's own login can
 * only read the registry.
 *
 *   register-audit-keys
 *   register-audit-keys --retire <id>
 *
 * Exit codes: 0 done; 1 failed (nothing changed); 2 usage or configuration error.
 */
import { Pool } from 'pg';
import { loadAuditKeyRing, type KeyRing } from '../config';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';

export const USAGE = 'Usage: register-audit-keys [--retire <key id>]\n' +
  'Needs DATABASE_ADMIN_URL (the database owner) and the gateway\'s AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID.';

export interface RegisterArgs { retire: string | null }

export function parseRegisterArgs(args: string[]): RegisterArgs | { error: string } {
  let retire: string | null = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--retire' && retire === null && args[i + 1] !== undefined) retire = args[++i]!;
    else return { error: `unexpected argument: ${String(args[i]).slice(0, 40)}` };
  }
  return { retire };
}

export interface RegisterReport {
  /** Ids in use (not retired). */
  registered: string[];
  added: string[];
  /** The id retired by this run, if any. */
  retired: string | null;
  /** Every retired id. */
  retiredIds: string[];
}

/** Registers the ring's ids (and retires one, if asked) in one transaction. */
export async function registerAuditKeys(admin: Pool, ring: KeyRing<string>, opts: { retire?: string | null } = {}): Promise<RegisterReport> {
  const retire = opts.retire ?? null;
  if (retire !== null && retire === ring.activeKeyId) throw new Error(`${retire} is the active audit key id; it can't be retired`);
  return withClient(admin, async c => {
    try {
      await c.query('BEGIN');
      const { rows: added } = await c.query<{ key_id: string }>(
        `INSERT INTO audit_key_registry (key_id) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING RETURNING key_id`,
        [[...ring.keys.keys()].filter(id => id !== retire)]);
      let retired: string | null = null;
      if (retire !== null) {
        const { rows: r } = await c.query<{ retired: boolean }>(
          'SELECT retired_at IS NOT NULL AS retired FROM audit_key_registry WHERE key_id = $1 FOR UPDATE', [retire]);
        if (!r[0]) throw new Error(`${retire} is not registered`);
        if (r[0].retired) throw new Error(`${retire} is already retired`);
        await c.query('UPDATE audit_key_registry SET retired_at = clock_timestamp() WHERE key_id = $1', [retire]);
        retired = retire;
      }
      const { rows } = await c.query<{ key_id: string; retired: boolean }>(
        'SELECT key_id, retired_at IS NOT NULL AS retired FROM audit_key_registry ORDER BY key_id');
      await c.query('COMMIT');
      return {
        registered: rows.filter(r => !r.retired).map(r => r.key_id), added: added.map(r => r.key_id).sort(), retired,
        retiredIds: rows.filter(r => r.retired).map(r => r.key_id),
      };
    } catch (err) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw err;
    }
  });
}

async function main(): Promise<number> {
  const args = parseRegisterArgs(process.argv.slice(2));
  if ('error' in args) { process.stderr.write(`${args.error}\n${USAGE}\n`); return 2; }
  const adminUrl = process.env['DATABASE_ADMIN_URL'];
  if (!adminUrl) { process.stderr.write(`DATABASE_ADMIN_URL is not set\n${USAGE}\n`); return 2; }
  let ring: KeyRing<string>;
  try { ring = loadAuditKeyRing(); } catch (err) {
    process.stderr.write(`${String((err as Error).message).slice(0, 300)}\n${USAGE}\n`);
    return 2;
  }
  const pool = new Pool({ connectionString: adminUrl, max: 1, ...CLI_POOL_OPTIONS });
  pool.on('error', () => { /* the next query reports it */ });
  try {
    const report = await registerAuditKeys(pool, ring, { retire: args.retire });
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    return 0;
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: String((err as Error).message).slice(0, 300), state: 'nothing was changed' }, null, 2) + '\n');
    return 1;
  } finally {
    await pool.end().catch(() => undefined);
  }
}

if (require.main === module) {
  void main().then(code => process.exit(code));
}
