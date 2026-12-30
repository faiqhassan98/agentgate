/**
 * recover-runs: the owner-run removal of what the gateway's database login
 * (agentgate_app) left behind, after the login is rotated:
 *  - junk runs, in EVERY state, with every receipt that names them. A junk run
 *    the login moved to a finished state is never purged by retention (it can
 *    leave retention_delete_at empty or set it to the year 9999), so it would
 *    stay in History and count towards an agent's evidence limit for good;
 *  - every circuit_breaker and rate_cap row. Both are short-lived state the
 *    gateway rebuilds (a real trip lasts CIRCUIT_BREAKER_RESET_SECONDS, a rate
 *    window one minute); the login can have filled them with trips and counts
 *    the gateway never wrote. Every gateway is stopped while this runs.
 *
 * A run is genuine if its first 'proposed' event verifies (src/audit/proposals.ts):
 * the gateway writes the row and that event in one transaction, and the login
 * can't compute the event's HMAC. Everything else is junk. Nothing the login
 * can add makes a junk run look protected:
 *  - events under a key id that was never registered count for nothing, and
 *    the command refuses to run at all if a registered id in use is missing
 *    from its ring (migration 029), so a genuine run is never junk for want
 *    of a key;
 *  - a receipt protects nothing on its own: a genuine receipt exists only for
 *    a verified decision, which exists only on a run with a verified proposal,
 *    which is kept anyway. Receipts naming a junk run's correlation_id are
 *    removed without checking their signatures (a made-up key id there can't
 *    block the command). None of them is the gateway's: correlation_id is
 *    unique and can't be changed (trig_action_runs_update), so a junk row
 *    never holds a genuine run's correlation_id.
 * A run whose first proposed event is under a RETIRED key id (migration 030)
 * may be genuine and can no longer be checked: --apply refuses while there is
 * one, unless --allow-retired-keys.
 * Junk audit events stay: the chain is append-only and later genuine events
 * link to them. Readers skip them (and alert, capped).
 *
 * Dry run by default: prints counts (by state, reason and audit key id) and a
 * few correlation ids. --apply needs --expect-junk <n>, the junk count of the
 * dry run, and refuses if it differs. In one transaction it:
 *   1. locks action_runs, approval_receipts, quorum_votes, circuit_breaker and
 *      rate_cap against writes;
 *   2. refuses if any session of agentgate_app (or another member of
 *      gateway_role) is connected (stop every gateway instance first);
 *   3. classifies every run (under the lock);
 *   4. removes the junk receipts and runs (their quorum votes go with them),
 *      with the two delete-guard triggers disabled for this transaction only,
 *      and empties circuit_breaker and rate_cap;
 *   5. re-enables the triggers, then checks that both are enabled, that no
 *      junk run is left, that exactly the genuine runs remain, and that both
 *      tables are empty; otherwise rolls everything back.
 * Take a database backup first (docs/operations.md, "Recovering from a
 * compromised database login").
 *
 * Run as the database owner (DATABASE_ADMIN_URL), with the gateway's audit key
 * ring (AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID). Never prints a key.
 *
 *   recover-runs                                    # dry run
 *   recover-runs --apply --expect-junk <n> [--allow-retired-keys]
 *
 * Exit codes: 0 done (dry run or applied); 1 refused or failed (nothing
 * changed); 2 usage or configuration error.
 */
import { Pool, type PoolClient } from 'pg';
import { loadAuditKeyRing, type KeyRing } from '../config';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { checkProposals, ProposalVerdicts } from '../audit/proposals';
import { readKeyRegistry, registryProblem } from '../audit/keyRegistry';
import { eventHashProblem, chainedEventFromRow } from '../audit/chain';
import { loadRunView, VIEW_ROW_COLUMNS, type EventRow, type ViewRow } from '../audit/proof';

export const USAGE = 'Usage: recover-runs [--apply --expect-junk <n> [--allow-retired-keys]]\n' +
  'Dry run unless --apply; --expect-junk is the junk count the dry run printed. Needs DATABASE_ADMIN_URL\n' +
  '(the database owner) and the gateway\'s AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID.';

export const WORKING_STATES = ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown'] as const;
export const ALL_STATES = [...WORKING_STATES, 'executed', 'failed', 'blocked', 'rejected', 'expired'] as const;
const GUARD_TRIGGERS = [
  { table: 'action_runs', trigger: 'trig_action_runs_delete' },
  { table: 'approval_receipts', trigger: 'approval_receipts_no_mutate' },
] as const;
const SAMPLE = 20;
const CHUNK = 5000;
/** Distinct audit key ids named in junkByKeyId (the rest are counted under "other"). */
const KEY_IDS_LISTED = 20;
const KEY_ID_SHAPE = /^[A-Za-z0-9_-]{1,32}$/;

/** The command refused (or rolled back); nothing was changed. */
export class RecoverRefused extends Error {}

export interface RecoverReport {
  applied: boolean;
  /** Runs looked at (every state). */
  examined: number;
  genuine: number;
  junk: number;
  /** Per state: genuine and junk runs. */
  byState: Record<string, { genuine: number; junk: number }>;
  junkByReason: Record<string, number>;
  /** Junk runs by the audit key id of their first proposed event ("none": no proposed event). */
  junkByKeyId: Record<string, number>;
  /** Junk runs whose first proposed event names a retired key id: they may be genuine. */
  junkUnderRetiredKey: number;
  junkSample: string[];
  /** Receipts naming junk runs (removed with them). */
  junkReceipts: number;
  /** Genuine working-state runs whose row says something their audit events don't: kept, reported. */
  genuineRowDiffers: number;
  genuineRowDiffersSample: string[];
  /** circuit_breaker and rate_cap rows (all removed by --apply). */
  breakerRows: number;
  breakerTripped: number;
  breakerToolsSample: string[];
  rateCapRows: number;
}

/** Test-only hooks inside the --apply transaction (to prove the final check rolls back). */
export interface RecoverHooks {
  afterDelete?: (c: PoolClient) => Promise<void>;
  afterEnable?: (c: PoolClient) => Promise<void>;
}

export interface RecoverOptions { apply: boolean; expectJunk?: number; allowRetiredKeys?: boolean }

export function parseRecoverArgs(args: string[]): RecoverOptions | { error: string } {
  let apply = false;
  let expectJunk: number | undefined;
  let allowRetiredKeys = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--apply' && !apply) apply = true;
    else if (a === '--allow-retired-keys' && !allowRetiredKeys) allowRetiredKeys = true;
    else if (a === '--expect-junk' && expectJunk === undefined) {
      const v = args[++i] ?? '';
      if (!/^\d{1,9}$/.test(v)) return { error: '--expect-junk needs the junk count the dry run printed (a whole number)' };
      expectJunk = Number(v);
    } else return { error: `unknown argument: ${a.slice(0, 40)}` };
  }
  if (apply && expectJunk === undefined) return { error: '--apply needs --expect-junk <n>: the junk count the dry run printed' };
  if (!apply && (expectJunk !== undefined || allowRetiredKeys)) return { error: '--expect-junk and --allow-retired-keys go with --apply' };
  return { apply, expectJunk, allowRetiredKeys };
}

/** The first 'proposed' event of each run (the one that decides it, src/audit/proposals.ts). */
async function firstProposed(c: PoolClient, ids: string[]): Promise<Map<string, EventRow>> {
  const out = new Map<string, EventRow>();
  if (ids.length === 0) return out;
  const { rows } = await c.query<EventRow>(
    `SELECT e.* FROM unnest($1::uuid[]) AS r(id)
       CROSS JOIN LATERAL (SELECT * FROM audit_events WHERE action_run_id = r.id AND event_type = 'proposed'
                            ORDER BY seq_no LIMIT 1) e`, [ids]);
  for (const r of rows) out.set(String(r.action_run_id), r);
  return out;
}

async function liveGatewaySessions(c: PoolClient): Promise<Array<{ usename: string; n: number }>> {
  const { rows } = await c.query<{ usename: string; n: number }>(
    `SELECT a.usename, count(*)::int AS n FROM pg_catalog.pg_stat_activity a
      WHERE a.pid <> pg_backend_pid() AND a.usename IS NOT NULL
        AND (a.usename = 'agentgate_app'
             OR a.usename IN (SELECT m.rolname FROM pg_catalog.pg_auth_members am
                                JOIN pg_catalog.pg_roles m ON m.oid = am.member
                               WHERE am.roleid = 'gateway_role'::regrole))
      GROUP BY a.usename ORDER BY a.usename`);
  return rows;
}

const inc = (o: Record<string, number>, k: string) => { o[k] = (o[k] ?? 0) + 1; };

export async function recoverRuns(
  admin: Pool, keys: KeyRing<string>, opts: RecoverOptions, hooks: RecoverHooks = {},
): Promise<RecoverReport> {
  const registry = await readKeyRegistry(admin);
  if (registry === null) throw new RecoverRefused('migration 029 is not applied (no audit key registry)');
  if (registry === 'pre030') throw new RecoverRefused('migration 030 is not applied');
  const problem = registryProblem(registry, keys);
  if (problem !== null) throw new RecoverRefused(`refused: ${problem}`);
  const retired = new Set(registry.retired);

  return withClient(admin, async c => {
    try {
      await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      if (opts.apply) {
        await c.query('LOCK TABLE action_runs, approval_receipts, quorum_votes, circuit_breaker, rate_cap IN SHARE ROW EXCLUSIVE MODE');
        const live = await liveGatewaySessions(c);
        if (live.length > 0) {
          throw new RecoverRefused(`--apply refused: ${live.map(l => `${l.n} session(s) of ${l.usename}`).join(', ')} connected ` +
            '(agentgate_app / gateway_role). Stop every gateway instance first (and rotate the login with rotate-app-login if it is compromised)');
        }
      }

      // Classify every run, in id order, a chunk at a time.
      const byState: Record<string, { genuine: number; junk: number }> = {};
      const junkByReason: Record<string, number> = {};
      const junkByKeyId: Record<string, number> = {};
      const junkIds: string[] = [];
      const junkCids: string[] = [];
      const genuineWorking: string[] = [];
      let examined = 0;
      let genuineCount = 0;
      let junkUnderRetiredKey = 0;
      for (let after = '00000000-0000-0000-0000-000000000000'; ;) {
        const { rows } = await c.query<{ id: string; correlation_id: string; current_state: string }>(
          `SELECT id, correlation_id, current_state FROM action_runs WHERE id > $1::uuid ORDER BY id LIMIT ${CHUNK}`, [after]);
        if (rows.length === 0) break;
        after = rows[rows.length - 1]!.id;
        examined += rows.length;
        const { verdict } = await checkProposals(c, keys, rows, { site: 'recover_runs', verdicts: new ProposalVerdicts(Infinity) });
        const junkHere = rows.filter(r => verdict.get(r.id) !== true);
        const first = await firstProposed(c, junkHere.map(r => r.id));
        for (const r of rows) {
          const s = (byState[r.current_state] ??= { genuine: 0, junk: 0 });
          if (verdict.get(r.id) === true) {
            s.genuine++;
            genuineCount++;
            if ((WORKING_STATES as readonly string[]).includes(r.current_state)) genuineWorking.push(r.id);
            continue;
          }
          s.junk++;
          junkIds.push(r.id);
          junkCids.push(r.correlation_id);
          const e = first.get(r.id);
          if (!e) { inc(junkByReason, 'no proposed event'); inc(junkByKeyId, 'none'); continue; }
          const ev = chainedEventFromRow(e);
          const kid = typeof ev.hmacKeyId === 'string' ? ev.hmacKeyId : '';
          const kidLabel = KEY_ID_SHAPE.test(kid) ? kid : 'invalid';
          if (kidLabel in junkByKeyId || Object.keys(junkByKeyId).length < KEY_IDS_LISTED) inc(junkByKeyId, kidLabel);
          else inc(junkByKeyId, 'other');
          if (retired.has(kid) && !keys.keys.has(kid)) { junkUnderRetiredKey++; inc(junkByReason, 'retired key id (can\'t be checked)'); }
          else if (!keys.keys.has(kid)) inc(junkByReason, 'unregistered or unknown key id');
          else inc(junkByReason, eventHashProblem(ev, keys) === null ? 'verifies' : 'proposed event does not verify');
        }
      }

      const differs: string[] = [];
      for (let i = 0; i < genuineWorking.length; i += CHUNK) {
        const { rows } = await c.query<ViewRow>(`SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = ANY($1::uuid[])`,
          [genuineWorking.slice(i, i + CHUNK)]);
        for (const row of rows) {
          const v = await loadRunView(c, keys, row, 'recover_runs');
          if (!v.ok || v.value.mismatches.length > 0) differs.push(row.correlation_id);
        }
      }
      let junkReceipts = 0;
      for (let i = 0; i < junkCids.length; i += CHUNK) {
        const { rows: rc } = await c.query<{ n: number }>(
          'SELECT count(*)::int AS n FROM approval_receipts WHERE correlation_id = ANY($1::text[])', [junkCids.slice(i, i + CHUNK)]);
        junkReceipts += rc[0]!.n;
      }
      const { rows: br } = await c.query<{ n: number; tripped: number; tools: string[] | null }>(
        `SELECT count(*)::int AS n, count(*) FILTER (WHERE tripped)::int AS tripped,
                (SELECT array_agg(t) FROM (SELECT left(tool_name, 64) AS t FROM circuit_breaker ORDER BY tool_name LIMIT ${SAMPLE}) s) AS tools
           FROM circuit_breaker`);
      const { rows: rcap } = await c.query<{ n: number }>('SELECT count(*)::int AS n FROM rate_cap');
      const report: RecoverReport = {
        applied: false, examined, genuine: genuineCount, junk: junkIds.length, byState, junkByReason, junkByKeyId,
        junkUnderRetiredKey, junkSample: junkCids.slice(0, SAMPLE), junkReceipts,
        genuineRowDiffers: differs.length, genuineRowDiffersSample: differs.slice(0, SAMPLE),
        breakerRows: br[0]!.n, breakerTripped: br[0]!.tripped, breakerToolsSample: br[0]!.tools ?? [], rateCapRows: rcap[0]!.n,
      };
      if (genuineCount + junkIds.length !== examined) throw new RecoverRefused('internal error: a run was not classified');
      if (!opts.apply) {
        await c.query('ROLLBACK');
        return report;
      }
      if (opts.expectJunk !== junkIds.length) {
        throw new RecoverRefused(`--apply refused: ${junkIds.length} junk run(s) now, but --expect-junk ${String(opts.expectJunk)}. ` +
          'Run the dry run again and check what changed');
      }
      if (junkUnderRetiredKey > 0 && opts.allowRetiredKeys !== true) {
        throw new RecoverRefused(`--apply refused: ${junkUnderRetiredKey} run(s) have a proposed event under a retired audit key id ` +
          '(they may be genuine, and can no longer be checked). Put the key back in the ring, or add --allow-retired-keys to remove them');
      }
      if (junkIds.length === 0 && report.breakerRows === 0 && report.rateCapRows === 0) {
        await c.query('ROLLBACK');
        return { ...report, applied: true };
      }

      await c.query('ALTER TABLE approval_receipts DISABLE TRIGGER approval_receipts_no_mutate');
      await c.query('ALTER TABLE action_runs DISABLE TRIGGER trig_action_runs_delete');
      let delReceipts = 0;
      let delRuns = 0;
      for (let i = 0; i < junkIds.length; i += CHUNK) {
        delReceipts += (await c.query('DELETE FROM approval_receipts WHERE correlation_id = ANY($1::text[])', [junkCids.slice(i, i + CHUNK)])).rowCount ?? 0;
        delRuns += (await c.query('DELETE FROM action_runs WHERE id = ANY($1::uuid[])', [junkIds.slice(i, i + CHUNK)])).rowCount ?? 0;
      }
      await c.query('DELETE FROM circuit_breaker');
      await c.query('DELETE FROM rate_cap');
      if (hooks.afterDelete) await hooks.afterDelete(c);
      await c.query('ALTER TABLE action_runs ENABLE TRIGGER trig_action_runs_delete');
      await c.query('ALTER TABLE approval_receipts ENABLE TRIGGER approval_receipts_no_mutate');
      if (hooks.afterEnable) await hooks.afterEnable(c);

      // The final check, in the same transaction: anything off rolls everything back.
      const { rows: trig } = await c.query<{ tgname: string; tgenabled: string }>(
        `SELECT t.tgname, t.tgenabled FROM pg_catalog.pg_trigger t
          WHERE (t.tgrelid, t.tgname) IN (('public.action_runs'::regclass, 'trig_action_runs_delete'),
                                          ('public.approval_receipts'::regclass, 'approval_receipts_no_mutate'))`);
      let junkLeft = 0;
      for (let i = 0; i < junkIds.length; i += CHUNK) {
        const { rows } = await c.query<{ n: number }>('SELECT count(*)::int AS n FROM action_runs WHERE id = ANY($1::uuid[])', [junkIds.slice(i, i + CHUNK)]);
        junkLeft += rows[0]!.n;
      }
      const { rows: left } = await c.query<{ runs: number; breaker: number; rate: number }>(
        `SELECT (SELECT count(*)::int FROM action_runs) AS runs, (SELECT count(*)::int FROM circuit_breaker) AS breaker,
                (SELECT count(*)::int FROM rate_cap) AS rate`);
      const problems: string[] = [];
      if (trig.length !== GUARD_TRIGGERS.length || trig.some(t => t.tgenabled !== 'O')) problems.push('a delete-guard trigger is not enabled');
      if (junkLeft !== 0) problems.push(`${junkLeft} junk run(s) left`);
      // No junk left and exactly the genuine count left: every genuine run is still there.
      if (left[0]!.runs !== genuineCount) problems.push(`${left[0]!.runs} run(s) left, expected the ${genuineCount} genuine ones`);
      if (delRuns !== junkIds.length) problems.push(`removed ${delRuns} runs, expected ${junkIds.length}`);
      if (delReceipts !== report.junkReceipts) problems.push(`removed ${delReceipts} receipts, expected ${report.junkReceipts}`);
      if (left[0]!.breaker !== 0 || left[0]!.rate !== 0) problems.push('circuit_breaker or rate_cap is not empty');
      if (problems.length > 0) throw new RecoverRefused(`final check failed (${problems.join('; ')}); everything was rolled back`);

      await c.query('COMMIT');
      return { ...report, applied: true };
    } catch (err) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw err;
    }
  });
}

async function main(): Promise<number> {
  const args = parseRecoverArgs(process.argv.slice(2));
  if ('error' in args) { process.stderr.write(`${args.error}\n${USAGE}\n`); return 2; }
  const adminUrl = process.env['DATABASE_ADMIN_URL'];
  if (!adminUrl) { process.stderr.write(`DATABASE_ADMIN_URL is not set\n${USAGE}\n`); return 2; }
  let keys: KeyRing<string>;
  try { keys = loadAuditKeyRing(); } catch (err) {
    process.stderr.write(`${String((err as Error).message).slice(0, 300)}\n${USAGE}\n`);
    return 2;
  }
  const pool = new Pool({ connectionString: adminUrl, max: 1, ...CLI_POOL_OPTIONS });
  pool.on('error', () => { /* the next query reports it */ });
  try {
    const report = await recoverRuns(pool, keys, args);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!args.apply && (report.junk > 0 || report.breakerRows > 0 || report.rateCapRows > 0)) {
      process.stderr.write(`dry run: nothing was changed. Take a backup, then run with --apply --expect-junk ${report.junk}` +
        `${report.junkUnderRetiredKey > 0 ? ' (and read junkUnderRetiredKey first)' : ''}.\n`);
    }
    return 0;
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: String((err as Error).message).slice(0, 500), state: 'nothing was changed' }, null, 2) + '\n');
    return 1;
  } finally {
    await pool.end().catch(() => undefined);
  }
}

if (require.main === module) {
  void main().then(code => process.exit(code));
}
