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
 * one, unless --allow-retired-keys. The same goes for a key id that is neither
 * in the ring nor retired (never registered, or registered under another
 * name): a database upgraded with only a newer key in the ring and registry
 * has genuine runs under the old key that can't be told from junk. --apply
 * refuses while there is one, unless --allow-unknown-keys; the dry run says so
 * in `warnings`. A first proposed event with no key id, or one that isn't
 * key-id-shaped, is junk for certain (the gateway never writes one).
 * Safety net, whatever the cause: a run whose first proposed event names a key
 * id in the ring and fails verification may be genuine too. Tampering looks
 * like this, but so does a wrong key value or anything on this machine that
 * reads stored events differently; 61d93d4 removed genuine runs, with no
 * warning, under a wrong value and under the database DateStyle 'German, DMY'.
 * Those two are now refused or pinned (the key check value, migration 031;
 * src/db/session.ts), and --apply refuses while there is such a run, unless
 * --allow-failed-verification. A run with no proposed event needs no flag.
 * Junk audit events stay: the chain is append-only and later genuine events
 * link to them. Readers skip them (and alert, capped).
 *
 * Any number of junk runs is handled in bounded memory: the junk set is kept in a
 * temporary table of this session (dropped when the transaction ends), not in this
 * process, and removed from there a chunk at a time.
 *
 * Dry run by default: prints counts (by state, reason and audit key id), a few
 * correlation ids, and junkFingerprint: a SHA-256 over the sorted junk run ids
 * with their states, and the sorted ids (correlation ids) of the receipts that
 * name them. --apply needs --expect-junk <fingerprint> and refuses if the junk
 * set under the lock gives a different one (a different set of the same size,
 * or a run in another state, included). In one transaction it:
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
 *   recover-runs --apply --expect-junk <fingerprint> [--allow-retired-keys] [--allow-unknown-keys]
 *                [--allow-failed-verification]
 *
 * Exit codes: 0 done (dry run or applied); 1 refused or failed (nothing
 * changed); 2 usage or configuration error.
 */
import { createHash, type Hash } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import { loadAuditKeyRing, type KeyRing } from '../config';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { orderedScan } from '../db/orderedScan';
import { pinnedConnection } from '../db/session';
import { schemaProblem } from '../db/sizeLimits';
import { checkProposals, ProposalVerdicts } from '../audit/proposals';
import { readKeyRegistry, registryProblem } from '../audit/keyRegistry';
import { loadRunView, VIEW_ROW_COLUMNS, type ViewRow } from '../audit/proof';

export const USAGE = 'Usage: recover-runs [--apply --expect-junk <fingerprint> [--allow-retired-keys] [--allow-unknown-keys] [--allow-failed-verification]]\n' +
  'Dry run unless --apply; --expect-junk is the junkFingerprint the dry run printed. Needs DATABASE_ADMIN_URL\n' +
  '(the database owner) and the gateway\'s AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID.';

export const WORKING_STATES = ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown'] as const;
export const ALL_STATES = [...WORKING_STATES, 'executed', 'failed', 'blocked', 'rejected', 'expired'] as const;
const GUARD_TRIGGERS = [
  { table: 'action_runs', trigger: 'trig_action_runs_delete' },
  { table: 'approval_receipts', trigger: 'approval_receipts_no_mutate' },
] as const;
const SAMPLE = 20;
const CHUNK = 5000;
/** The ids of one chunk of junk runs ($1 < n <= $2), as an array: each is looked up by id, never a join over the whole table. */
const JUNK_IDS = 'ARRAY(SELECT j.id FROM recover_runs_junk j WHERE j.n > $1 AND j.n <= $2)';
/** Distinct audit key ids named in junkByKeyId (the rest are counted under "other"). */
const KEY_IDS_LISTED = 20;
const KEY_ID_SHAPE = /^[A-Za-z0-9_-]{1,32}$/;
const FINGERPRINT_SHAPE = /^[0-9a-f]{64}$/;
const REASON_UNKNOWN_KEY = 'key id neither in the ring nor retired (may be genuine)';
const REASON_FAILED = 'proposed event does not verify';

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
  /**
   * Junk runs whose first proposed event names a key id that is neither in the
   * ring nor retired: they may be genuine runs whose key is missing.
   */
  junkUnderUnknownKey: number;
  /** Those key ids (at most 20). */
  unknownKeyIds: string[];
  /**
   * Junk runs whose first proposed event names a key id in the ring and fails
   * verification: tampering, or a wrong key value or an environment problem,
   * so they may be genuine.
   */
  junkFailedVerification: number;
  /** SHA-256 over the sorted junk run ids with their states and the sorted junk receipt ids: --expect-junk. */
  junkFingerprint: string;
  /** Plain-language warnings to read before --apply. */
  warnings: string[];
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

export interface RecoverOptions {
  apply: boolean;
  /** The dry run's junkFingerprint. */
  expectJunk?: string;
  allowRetiredKeys?: boolean;
  allowUnknownKeys?: boolean;
  allowFailedVerification?: boolean;
}

export function parseRecoverArgs(args: string[]): RecoverOptions | { error: string } {
  let apply = false;
  let expectJunk: string | undefined;
  let allowRetiredKeys = false;
  let allowUnknownKeys = false;
  let allowFailedVerification = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--apply' && !apply) apply = true;
    else if (a === '--allow-retired-keys' && !allowRetiredKeys) allowRetiredKeys = true;
    else if (a === '--allow-unknown-keys' && !allowUnknownKeys) allowUnknownKeys = true;
    else if (a === '--allow-failed-verification' && !allowFailedVerification) allowFailedVerification = true;
    else if (a === '--expect-junk' && expectJunk === undefined) {
      const v = args[++i] ?? '';
      if (!FINGERPRINT_SHAPE.test(v)) return { error: '--expect-junk needs the junkFingerprint the dry run printed (64 hex characters)' };
      expectJunk = v;
    } else return { error: `unknown argument: ${a.slice(0, 40)}` };
  }
  if (apply && expectJunk === undefined) return { error: '--apply needs --expect-junk <fingerprint>: the junkFingerprint the dry run printed' };
  if (!apply && (expectJunk !== undefined || allowRetiredKeys || allowUnknownKeys || allowFailedVerification)) {
    return { error: '--expect-junk, --allow-retired-keys, --allow-unknown-keys and --allow-failed-verification go with --apply' };
  }
  return { apply, expectJunk, allowRetiredKeys, allowUnknownKeys, allowFailedVerification };
}

/**
 * The junk set's fingerprint: SHA-256 over the junk run ids with their states
 * and the ids (correlation ids) of the receipts naming them, each list sorted.
 */
export function junkFingerprint(runs: Array<{ id: string; state: string }>, receiptIds: string[]): string {
  const h = fingerprintStart();
  for (const r of [...runs].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) h.update(`${r.id}:${r.state}\n`);
  h.update('receipts\n');
  for (const id of [...receiptIds].sort()) h.update(`${id}\n`);
  return h.digest('hex');
}
const fingerprintStart = (): Hash => createHash('sha256').update('pactra-recover-runs-v1\nruns\n');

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
  const schema = await schemaProblem(admin);
  if (schema !== null) throw new RecoverRefused(schema);
  const registry = await readKeyRegistry(admin);
  if (registry === null) throw new RecoverRefused('migration 029 is not applied (no audit key registry)');
  if (registry === 'pre030' || registry === 'pre031') throw new RecoverRefused('migration 031 is not applied (npm run migrate)');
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
      // The junk runs, numbered 1..junk in id order. Private to this session, gone with the transaction.
      await c.query('CREATE TEMP TABLE recover_runs_junk (n bigint PRIMARY KEY, id uuid NOT NULL, state text NOT NULL, cid text NOT NULL) ON COMMIT DROP');
      const fp = fingerprintStart();
      let junk = 0;
      const junkSample: string[] = [];
      const unknownKeyIds = new Set<string>();
      let unknownKeyIdsMore = false;
      let differs = 0;
      const differsSample: string[] = [];
      let examined = 0;
      let genuineCount = 0;
      let junkUnderRetiredKey = 0;
      let junkUnderUnknownKey = 0;
      let junkFailedVerification = 0;
      for (let after = '00000000-0000-0000-0000-000000000000'; ;) {
        const { rows } = await orderedScan<{ id: string; correlation_id: string; current_state: string }>(c,
          `SELECT id, correlation_id, current_state FROM action_runs WHERE id > $1::uuid ORDER BY id LIMIT ${CHUNK}`, [after]);
        if (rows.length === 0) break;
        after = rows[rows.length - 1]!.id;
        examined += rows.length;
        const why = new Map<string, { keyId: string; problem: string } | null>();
        const { verdict } = await checkProposals(c, keys, rows, {
          site: 'recover_runs', verdicts: new ProposalVerdicts(Infinity), onJunk: (id, first) => { why.set(id, first); },
        });
        const working: string[] = [];
        const junkHere: typeof rows = [];
        for (const r of rows) {
          const s = (byState[r.current_state] ??= { genuine: 0, junk: 0 });
          if (verdict.get(r.id) === true) {
            s.genuine++;
            genuineCount++;
            if ((WORKING_STATES as readonly string[]).includes(r.current_state)) working.push(r.id);
            continue;
          }
          s.junk++;
          junkHere.push(r);
          fp.update(`${r.id}:${r.current_state}\n`);
          if (junkSample.length < SAMPLE) junkSample.push(r.correlation_id);
          const first = why.get(r.id) ?? null;
          if (first === null) { inc(junkByReason, 'no proposed event'); inc(junkByKeyId, 'none'); continue; }
          const kid = first.keyId;
          const kidLabel = KEY_ID_SHAPE.test(kid) ? kid : 'invalid';
          if (kidLabel in junkByKeyId || Object.keys(junkByKeyId).length < KEY_IDS_LISTED) inc(junkByKeyId, kidLabel);
          else inc(junkByKeyId, 'other');
          if (retired.has(kid) && !keys.keys.has(kid)) { junkUnderRetiredKey++; inc(junkByReason, 'retired key id (can\'t be checked)'); }
          else if (kidLabel === 'invalid') inc(junkByReason, 'no valid key id');
          else if (!keys.keys.has(kid)) {
            // Never registered, or registered and missing from the ring: a genuine run under a
            // key nobody put in the ring or registry looks exactly like this.
            junkUnderUnknownKey++;
            inc(junkByReason, REASON_UNKNOWN_KEY);
            if (unknownKeyIds.has(kid) || unknownKeyIds.size < KEY_IDS_LISTED) unknownKeyIds.add(kid);
            else unknownKeyIdsMore = true;
          }
          else {
            // A ring key id: tampering, a wrong key value, or this machine reading the event differently.
            junkFailedVerification++;
            inc(junkByReason, REASON_FAILED);
          }
        }
        if (junkHere.length > 0) {
          await c.query(
            'INSERT INTO recover_runs_junk SELECT * FROM unnest($1::bigint[], $2::uuid[], $3::text[], $4::text[])',
            [junkHere.map((_, i) => junk + i + 1), junkHere.map(r => r.id), junkHere.map(r => r.current_state), junkHere.map(r => r.correlation_id)]);
          junk += junkHere.length;
        }
        if (working.length > 0) {
          const { rows: views } = await c.query<ViewRow>(`SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = ANY($1::uuid[]) ORDER BY id`, [working]);
          for (const row of views) {
            const v = await loadRunView(c, keys, row, 'recover_runs');
            if (v.ok && v.value.mismatches.length === 0) continue;
            differs++;
            if (differsSample.length < SAMPLE) differsSample.push(row.correlation_id);
          }
        }
      }
      await c.query('ANALYZE recover_runs_junk');

      // The receipts naming junk runs, sorted, a page at a time.
      let junkReceipts = 0;
      fp.update('receipts\n');
      await c.query(`DECLARE recover_runs_receipts NO SCROLL CURSOR FOR
        SELECT r.correlation_id FROM approval_receipts r JOIN recover_runs_junk j ON r.correlation_id = j.cid
         ORDER BY r.correlation_id COLLATE "C"`);
      for (;;) {
        const { rows } = await c.query<{ correlation_id: string }>(`FETCH ${CHUNK} FROM recover_runs_receipts`);
        for (const r of rows) fp.update(`${r.correlation_id}\n`);
        junkReceipts += rows.length;
        if (rows.length < CHUNK) break;
      }
      await c.query('CLOSE recover_runs_receipts');
      const fingerprint = fp.digest('hex');
      const warnings: string[] = [];
      if (junkUnderUnknownKey > 0) {
        warnings.push(`${junkUnderUnknownKey} junk run(s) have a first proposed event under audit key id(s) ` +
          `${[...unknownKeyIds].join(', ')}${unknownKeyIdsMore ? ' (and others)' : ''} ` +
          'that are neither in the ring nor retired. These may be genuine runs whose key is missing from AUDIT_HMAC_KEYS ' +
          '(for example a database upgraded with only a newer key registered). If you have the key, put it in the ring, ' +
          'register it (register-audit-keys) and run the dry run again. --apply refuses while there are any, unless --allow-unknown-keys.');
      }
      if (junkFailedVerification > 0) {
        warnings.push(`${junkFailedVerification} junk run(s) have a first proposed event under a key id in the ring that does not verify. ` +
          'This can be tampering, OR a wrong key value or an environment problem (anything that makes this machine read stored ' +
          'events differently), so genuine runs may be listed. Check the key values and the database settings before going on. ' +
          '--apply refuses while there are any, unless --allow-failed-verification.');
      }
      if (junkUnderRetiredKey > 0) {
        warnings.push(`${junkUnderRetiredKey} junk run(s) have a first proposed event under a retired audit key id. ` +
          'These may be genuine runs and can no longer be checked. --apply refuses while there are any, unless --allow-retired-keys.');
      }
      const { rows: br } = await c.query<{ n: number; tripped: number; tools: string[] | null }>(
        `SELECT count(*)::int AS n, count(*) FILTER (WHERE tripped)::int AS tripped,
                (SELECT array_agg(t) FROM (SELECT left(tool_name, 64) AS t FROM circuit_breaker ORDER BY tool_name LIMIT ${SAMPLE}) s) AS tools
           FROM circuit_breaker`);
      const { rows: rcap } = await c.query<{ n: number }>('SELECT count(*)::int AS n FROM rate_cap');
      const report: RecoverReport = {
        applied: false, examined, genuine: genuineCount, junk, byState, junkByReason, junkByKeyId,
        junkUnderRetiredKey, junkUnderUnknownKey, unknownKeyIds: [...unknownKeyIds], junkFailedVerification, junkFingerprint: fingerprint, warnings, junkSample, junkReceipts,
        genuineRowDiffers: differs, genuineRowDiffersSample: differsSample,
        breakerRows: br[0]!.n, breakerTripped: br[0]!.tripped, breakerToolsSample: br[0]!.tools ?? [], rateCapRows: rcap[0]!.n,
      };
      if (genuineCount + junk !== examined) throw new RecoverRefused('internal error: a run was not classified');
      if (!opts.apply) {
        await c.query('ROLLBACK');
        return report;
      }
      if (opts.expectJunk !== fingerprint) {
        throw new RecoverRefused(`--apply refused: the junk set now (${junk} run(s), ${junkReceipts} receipt(s)) has ` +
          `fingerprint ${fingerprint}, not the --expect-junk given. Run the dry run again and check what changed`);
      }
      if (junkUnderRetiredKey > 0 && opts.allowRetiredKeys !== true) {
        throw new RecoverRefused(`--apply refused: ${junkUnderRetiredKey} run(s) have a proposed event under a retired audit key id ` +
          '(they may be genuine, and can no longer be checked). Put the key back in the ring, or add --allow-retired-keys to remove them');
      }
      if (junkUnderUnknownKey > 0 && opts.allowUnknownKeys !== true) {
        throw new RecoverRefused(`--apply refused: ${junkUnderUnknownKey} run(s) have a first proposed event under audit key id(s) ` +
          `${[...unknownKeyIds].join(', ')} neither in the ring nor retired (they may be genuine runs whose key is missing). ` +
          'Put the key in the ring and register it, or add --allow-unknown-keys to remove them');
      }
      if (junkFailedVerification > 0 && opts.allowFailedVerification !== true) {
        throw new RecoverRefused(`--apply refused: ${junkFailedVerification} run(s) have a first proposed event under a key id in the ring ` +
          'that does not verify (tampering, or a wrong key value or an environment problem: they may be genuine). ' +
          'Read the dry run\'s warnings; add --allow-failed-verification to remove them');
      }
      if (junk === 0 && report.breakerRows === 0 && report.rateCapRows === 0) {
        await c.query('ROLLBACK');
        return { ...report, applied: true };
      }

      await c.query('ALTER TABLE approval_receipts DISABLE TRIGGER approval_receipts_no_mutate');
      await c.query('ALTER TABLE action_runs DISABLE TRIGGER trig_action_runs_delete');
      let delReceipts = 0;
      let delRuns = 0;
      for (let i = 0; i < junk; i += CHUNK) {
        delReceipts += (await c.query(
          'DELETE FROM approval_receipts r USING recover_runs_junk j WHERE j.n > $1 AND j.n <= $2 AND r.correlation_id = j.cid', [i, i + CHUNK])).rowCount ?? 0;
        delRuns += (await c.query(
          `DELETE FROM action_runs WHERE id = ANY(${JUNK_IDS})`, [i, i + CHUNK])).rowCount ?? 0;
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
      for (let i = 0; i < junk; i += CHUNK) {
        const { rows } = await c.query<{ n: number }>(
          `SELECT count(*)::int AS n FROM action_runs WHERE id = ANY(${JUNK_IDS})`, [i, i + CHUNK]);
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
      if (delRuns !== junk) problems.push(`removed ${delRuns} runs, expected ${junk}`);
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
  const pool = new Pool({ ...pinnedConnection(adminUrl), max: 1, ...CLI_POOL_OPTIONS });
  pool.on('error', () => { /* the next query reports it */ });
  try {
    const report = await recoverRuns(pool, keys, args);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    if (!args.apply && (report.junk > 0 || report.breakerRows > 0 || report.rateCapRows > 0)) {
      for (const w of report.warnings) process.stderr.write(`WARNING: ${w}\n`);
      process.stderr.write(`dry run: nothing was changed. Read the report${report.warnings.length > 0 ? ' and the warnings' : ''}, ` +
        `take a backup, then run with --apply --expect-junk ${report.junkFingerprint}.\n`);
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
