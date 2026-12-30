/**
 * recover-runs: the owner-run removal of junk runs the gateway's database login
 * (agentgate_app) left in working states, after the login is rotated.
 *
 * A run is genuine if it has a verified 'proposed' event (src/audit/proposals.ts):
 * the gateway writes the row and that event in one transaction, and the login
 * can't compute the event's HMAC. Everything else in a working state (proposed,
 * pending_approval, approved, executing, outcome_unknown) is junk: it is
 * removed, with every receipt that names it. Nothing the login can add makes a
 * junk run look protected:
 *  - events under a key id that was never registered count for nothing, and
 *    the command refuses to run at all if a registered id is missing from its
 *    ring (migration 029), so a genuine run is never junk for want of a key;
 *  - a receipt protects nothing on its own: a genuine receipt exists only for
 *    a verified decision, which exists only on a run with a verified proposal,
 *    which is kept anyway. Receipts naming a junk run's correlation_id are
 *    removed without checking their signatures (a made-up key id there can't
 *    block the command). None of them is the gateway's: correlation_id is
 *    unique and can't be changed (trig_action_runs_update), so a junk row
 *    never holds a genuine run's correlation_id.
 * Junk audit events stay: the chain is append-only and later genuine events
 * link to them. Readers skip them (and alert, capped).
 *
 * Dry run by default: prints counts, reasons and a few run ids. --apply, in one
 * transaction:
 *   1. locks action_runs, approval_receipts and quorum_votes against writes;
 *   2. refuses if any session of agentgate_app (or another member of
 *      gateway_role) is connected (stop every gateway instance first);
 *   3. classifies every working-state run (under the lock);
 *   4. removes the junk receipts and runs (their quorum votes go with them),
 *      with the two delete-guard triggers disabled for this transaction only;
 *   5. re-enables the triggers, then checks that both are enabled, that every
 *      genuine run still exists and that exactly the junk was removed;
 *      otherwise rolls everything back.
 * Take a database backup first (docs/operations.md, "Recovering from a
 * compromised database login").
 *
 * Run as the database owner (DATABASE_ADMIN_URL), with the gateway's audit key
 * ring (AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID). Never prints a key.
 *
 *   recover-runs            # dry run
 *   recover-runs --apply
 *
 * Exit codes: 0 done (dry run or applied); 1 refused or failed (nothing
 * changed); 2 usage or configuration error.
 */
import { Pool, type PoolClient } from 'pg';
import { loadAuditKeyRing, type KeyRing } from '../config';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { checkProposals, ProposalVerdicts } from '../audit/proposals';
import { registeredKeyIds, registryProblem } from '../audit/keyRegistry';
import { eventHashProblem, chainedEventFromRow } from '../audit/chain';
import { loadRunView, VIEW_ROW_COLUMNS, type EventRow, type ViewRow } from '../audit/proof';

export const USAGE = 'Usage: recover-runs [--apply]\n' +
  'Dry run unless --apply. Needs DATABASE_ADMIN_URL (the database owner) and the gateway\'s AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID.';

export const WORKING_STATES = ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown'] as const;
const GUARD_TRIGGERS = [
  { table: 'action_runs', trigger: 'trig_action_runs_delete' },
  { table: 'approval_receipts', trigger: 'approval_receipts_no_mutate' },
] as const;
const SAMPLE = 20;
const CHUNK = 5000;

/** The command refused (or rolled back); nothing was changed. */
export class RecoverRefused extends Error {}

export interface RecoverReport {
  applied: boolean;
  /** Working-state runs looked at. */
  examined: number;
  genuine: number;
  junk: number;
  junkByReason: Record<string, number>;
  junkSample: string[];
  /** Receipts naming junk runs (removed with them). */
  junkReceipts: number;
  /** Genuine runs whose row says something their audit events don't: kept, reported. */
  genuineRowDiffers: number;
  genuineRowDiffersSample: string[];
}

/** Test-only hooks inside the --apply transaction (to prove the final check rolls back). */
export interface RecoverHooks {
  afterDelete?: (c: PoolClient) => Promise<void>;
  afterEnable?: (c: PoolClient) => Promise<void>;
}

export function parseRecoverArgs(args: string[]): { apply: boolean } | { error: string } {
  let apply = false;
  for (const a of args) {
    if (a === '--apply') apply = true;
    else return { error: `unknown argument: ${a.slice(0, 40)}` };
  }
  return { apply };
}

/** Why each junk run is junk (from its proposed events, if any). */
async function junkReasons(c: PoolClient, keys: KeyRing<string>, junk: string[]): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  const add = (k: string) => { out[k] = (out[k] ?? 0) + 1; };
  for (let i = 0; i < junk.length; i += CHUNK) {
    const part = junk.slice(i, i + CHUNK);
    const { rows } = await c.query<EventRow>(
      `SELECT * FROM audit_events WHERE action_run_id = ANY($1::uuid[]) AND event_type = 'proposed'`, [part]);
    const byRun = new Map<string, string[]>();
    for (const r of rows) {
      const e = chainedEventFromRow(r);
      const why = typeof e.hmacKeyId === 'string' && keys.keys.has(e.hmacKeyId) ? eventHashProblem(e, keys) ?? 'verifies' : 'unknown key id';
      const list = byRun.get(e.actionRunId ?? '') ?? [];
      list.push(why);
      byRun.set(e.actionRunId ?? '', list);
    }
    for (const id of part) {
      const whys = byRun.get(id);
      if (!whys) add('no proposed event');
      else if (whys.includes('unknown key id')) add('unregistered or unknown key id');
      else add('proposed event does not verify');
    }
  }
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

export async function recoverRuns(
  admin: Pool, keys: KeyRing<string>, opts: { apply: boolean }, hooks: RecoverHooks = {},
): Promise<RecoverReport> {
  const registered = await registeredKeyIds(admin);
  if (registered === null) throw new RecoverRefused('migration 029 is not applied (no audit key registry)');
  const problem = registryProblem(registered, keys);
  if (problem !== null) throw new RecoverRefused(`refused: ${problem}`);

  return withClient(admin, async c => {
    try {
      await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      if (opts.apply) {
        await c.query('LOCK TABLE action_runs, approval_receipts, quorum_votes IN SHARE ROW EXCLUSIVE MODE');
        const live = await liveGatewaySessions(c);
        if (live.length > 0) {
          throw new RecoverRefused(`--apply refused: ${live.map(l => `${l.n} session(s) of ${l.usename}`).join(', ')} connected ` +
            '(agentgate_app / gateway_role). Stop every gateway instance first (and rotate the login with rotate-app-login if it is compromised)');
        }
      }

      const { rows: runs } = await c.query<{ id: string; correlation_id: string }>(
        'SELECT id, correlation_id FROM action_runs WHERE current_state = ANY($1::text[]) ORDER BY id', [[...WORKING_STATES]]);
      const { verdict } = await checkProposals(c, keys, runs, { site: 'recover_runs', verdicts: new ProposalVerdicts(Infinity) });
      const genuine = runs.filter(r => verdict.get(r.id) === true);
      const junk = runs.filter(r => verdict.get(r.id) !== true);
      if (genuine.length + junk.length !== runs.length) throw new RecoverRefused('internal error: a run was not classified');

      const differs: string[] = [];
      for (let i = 0; i < genuine.length; i += CHUNK) {
        const { rows } = await c.query<ViewRow>(`SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = ANY($1::uuid[])`,
          [genuine.slice(i, i + CHUNK).map(r => r.id)]);
        for (const row of rows) {
          const v = await loadRunView(c, keys, row, 'recover_runs');
          if (!v.ok || v.value.mismatches.length > 0) differs.push(row.correlation_id);
        }
      }
      const junkCids = junk.map(r => r.correlation_id);
      const { rows: rc } = await c.query<{ n: number }>(
        'SELECT count(*)::int AS n FROM approval_receipts WHERE correlation_id = ANY($1::text[])', [junkCids]);
      const report: RecoverReport = {
        applied: false, examined: runs.length, genuine: genuine.length, junk: junk.length,
        junkByReason: await junkReasons(c, keys, junk.map(r => r.id)), junkSample: junkCids.slice(0, SAMPLE),
        junkReceipts: rc[0]!.n, genuineRowDiffers: differs.length, genuineRowDiffersSample: differs.slice(0, SAMPLE),
      };
      if (!opts.apply || junk.length === 0) {
        await c.query('ROLLBACK');
        return { ...report, applied: opts.apply };
      }

      await c.query('ALTER TABLE approval_receipts DISABLE TRIGGER approval_receipts_no_mutate');
      const delReceipts = await c.query('DELETE FROM approval_receipts WHERE correlation_id = ANY($1::text[])', [junkCids]);
      await c.query('ALTER TABLE action_runs DISABLE TRIGGER trig_action_runs_delete');
      const delRuns = await c.query('DELETE FROM action_runs WHERE id = ANY($1::uuid[]) AND current_state = ANY($2::text[])',
        [junk.map(r => r.id), [...WORKING_STATES]]);
      if (hooks.afterDelete) await hooks.afterDelete(c);
      await c.query('ALTER TABLE action_runs ENABLE TRIGGER trig_action_runs_delete');
      await c.query('ALTER TABLE approval_receipts ENABLE TRIGGER approval_receipts_no_mutate');
      if (hooks.afterEnable) await hooks.afterEnable(c);

      // The final check, in the same transaction: anything off rolls everything back.
      const { rows: trig } = await c.query<{ tgname: string; tgenabled: string }>(
        `SELECT t.tgname, t.tgenabled FROM pg_catalog.pg_trigger t
          WHERE (t.tgrelid, t.tgname) IN (('public.action_runs'::regclass, 'trig_action_runs_delete'),
                                          ('public.approval_receipts'::regclass, 'approval_receipts_no_mutate'))`);
      const { rows: left } = await c.query<{ n: number }>(
        'SELECT count(*)::int AS n FROM action_runs WHERE id = ANY($1::uuid[])', [genuine.map(r => r.id)]);
      const problems: string[] = [];
      if (trig.length !== GUARD_TRIGGERS.length || trig.some(t => t.tgenabled !== 'O')) problems.push('a delete-guard trigger is not enabled');
      if (left[0]!.n !== genuine.length) problems.push(`${genuine.length - left[0]!.n} genuine run(s) missing`);
      if (delRuns.rowCount !== junk.length) problems.push(`removed ${delRuns.rowCount ?? 0} runs, expected ${junk.length}`);
      if (delReceipts.rowCount !== report.junkReceipts) problems.push(`removed ${delReceipts.rowCount ?? 0} receipts, expected ${report.junkReceipts}`);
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
    if (!args.apply && report.junk > 0) process.stderr.write('dry run: nothing was changed. Take a backup, then run with --apply.\n');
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
