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
 * It also sets each registered ring id's check value (migration 031: an HMAC
 * of a fixed text and the id under the key, src/audit/keyRegistry.ts), only
 * once the earliest event under that id verifies with the ring's value, or the
 * id has no events. A check value already set is never changed: a ring value
 * that doesn't give it is refused. If the earliest event under an id doesn't
 * verify, either the ring's value is wrong or the database login appended junk
 * under the id before any gateway wrote under it (an id added to the ring but
 * not yet registered). Only for the second, and only for an id that isn't
 * active: --override-unverified <id> sets the value anyway (docs/operations.md,
 * "Audit key check values").
 *
 * Run as the database owner (DATABASE_ADMIN_URL); the gateway's own login can
 * only read the registry.
 *
 *   register-audit-keys [--override-unverified <id>]...
 *   register-audit-keys --retire <id>
 *
 * Exit codes: 0 done; 1 failed (nothing changed); 2 usage or configuration error.
 */
import { Pool } from 'pg';
import { loadAuditKeyRing, type KeyRing } from '../config';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { pinnedConnection } from '../db/session';
import { keyCheckValue } from '../audit/keyRegistry';
import { chainedEventFromRow, eventHashProblem } from '../audit/chain';
import type { EventRow } from '../audit/proof';
import { forEachEventAt, locateEvents } from '../audit/eventReads';
import { schemaProblem } from '../db/sizeLimits';

export const USAGE = 'Usage: register-audit-keys [--retire <key id>] [--override-unverified <key id>]...\n' +
  'Needs DATABASE_ADMIN_URL (the database owner) and the gateway\'s AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID.';

const KEY_ID_SHAPE = /^[A-Za-z0-9_-]{1,32}$/;

export interface RegisterArgs { retire: string | null; overrideUnverified: string[] }

export function parseRegisterArgs(args: string[]): RegisterArgs | { error: string } {
  let retire: string | null = null;
  const overrideUnverified: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--retire' && retire === null && args[i + 1] !== undefined) retire = args[++i]!;
    else if (args[i] === '--override-unverified' && args[i + 1] !== undefined && KEY_ID_SHAPE.test(args[i + 1]!)) {
      overrideUnverified.push(args[++i]!);
    } else return { error: `unexpected argument: ${String(args[i]).slice(0, 40)}` };
  }
  return { retire, overrideUnverified };
}

export interface RegisterReport {
  /** Ids in use (not retired). */
  registered: string[];
  added: string[];
  /** The id retired by this run, if any. */
  retired: string | null;
  /** Every retired id. */
  retiredIds: string[];
  /** Ids whose check value this run set. */
  checkValuesSet: string[];
  /** Of those, ids set with --override-unverified (their earliest event did not verify). */
  overridden: string[];
}

/**
 * Registers the ring's ids, sets their check values (see the file comment) and
 * retires one, if asked, in one transaction: anything refused changes nothing.
 */
export async function registerAuditKeys(
  admin: Pool, ring: KeyRing<string>, opts: { retire?: string | null; overrideUnverified?: string[] } = {},
): Promise<RegisterReport> {
  const schema = await schemaProblem(admin);
  if (schema !== null) throw new Error(schema);
  const retire = opts.retire ?? null;
  const override = new Set(opts.overrideUnverified ?? []);
  if (retire !== null && retire === ring.activeKeyId) throw new Error(`${retire} is the active audit key id; it can't be retired`);
  for (const id of override) {
    if (!ring.keys.has(id)) throw new Error(`--override-unverified ${id}: that id is not in AUDIT_HMAC_KEYS`);
    if (id === ring.activeKeyId) {
      throw new Error(`--override-unverified ${id}: it is the active audit key id (gateways write under it), so its earliest event must verify`);
    }
  }
  return withClient(admin, async c => {
    try {
      await c.query('BEGIN');
      await c.query('LOCK TABLE audit_key_registry IN SHARE ROW EXCLUSIVE MODE');
      const { rows: added } = await c.query<{ key_id: string }>(
        `INSERT INTO audit_key_registry (key_id) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING RETURNING key_id`,
        [[...ring.keys.keys()].filter(id => id !== retire)]);

      // Check values: every registered id in the ring.
      const { rows: reg } = await c.query<{ key_id: string; check_value: string | null }>(
        'SELECT key_id, check_value FROM audit_key_registry WHERE key_id = ANY($1::text[]) ORDER BY key_id', [[...ring.keys.keys()]]);
      const checkValuesSet: string[] = [];
      const overridden: string[] = [];
      for (const r of reg) {
        const expected = keyCheckValue(ring.keys.get(r.key_id)!, r.key_id);
        if (r.check_value !== null) {
          if (r.check_value !== expected) {
            throw new Error(`the value of audit key ${r.key_id} in AUDIT_HMAC_KEYS doesn't match its check value in the database ` +
              '(a wrong key value; a check value is never changed). Use the key that signed its events');
          }
          continue;
        }
        let unverifiedSeq: string | null = null;
        await forEachEventAt<EventRow>(c, await locateEvents(c, 'hmac_key_id = $1', [r.key_id], 1), page => {
          for (const e of page) if (eventHashProblem(chainedEventFromRow(e), ring) !== null) unverifiedSeq = String(e.seq_no);
        });
        if (unverifiedSeq !== null) {
          if (!override.has(r.key_id)) {
            throw new Error(`the earliest event under ${r.key_id} (seq_no ${String(unverifiedSeq)}) does not verify with this ring's value ` +
              `for ${r.key_id}. Either the value is wrong (use the key that signed its events), or the database login appended junk ` +
              `under ${r.key_id} before any gateway wrote under it. Only if you are sure no gateway ever wrote under it: ` +
              `register-audit-keys --override-unverified ${r.key_id} (docs/operations.md, "Audit key check values")`);
          }
          overridden.push(r.key_id);
        }
        await c.query('UPDATE audit_key_registry SET check_value = $2 WHERE key_id = $1', [r.key_id, expected]);
        checkValuesSet.push(r.key_id);
      }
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
        retiredIds: rows.filter(r => r.retired).map(r => r.key_id), checkValuesSet, overridden,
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
  const pool = new Pool({ ...pinnedConnection(adminUrl), max: 1, ...CLI_POOL_OPTIONS });
  pool.on('error', () => { /* the next query reports it */ });
  try {
    const report = await registerAuditKeys(pool, ring, { retire: args.retire, overrideUnverified: args.overrideUnverified });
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
