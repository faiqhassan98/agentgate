/**
 * Which runs have a verified proposal: the cheap check every path that walks
 * many runs makes first (the executor, the sweeper, the run lists, recover-runs).
 *
 * The gateway writes a run's row and its 'proposed' event in one transaction,
 * so every genuine run has one, and it is the run's FIRST 'proposed' event (the
 * lowest seq_no naming the run): the run id is a random UUID nobody else knows
 * until that transaction commits, and the database refuses a run whose id
 * already has events (migration 026). The database login can insert rows, and
 * 'proposed' events naming any run (it can read genuine run ids), but can't
 * compute an event's HMAC. So a run passes if its first 'proposed' event:
 *   - has a valid HMAC under a key in the ring (src/audit/chain.ts), and
 *   - names this run (action_run_id, covered by the HMAC).
 * Only that one event is loaded per run: junk 'proposed' events naming a run
 * cost nothing here, however many there are.
 * That is enough to show the gateway wrote the run. Nothing else is compared
 * here: a genuine run whose row was changed afterwards (any field) still
 * passes, so the paths that act on it (or show it) prove it in full
 * (src/audit/proof.ts) and refuse it with an audited reason, as before.
 * Failing means the gateway never wrote the run: it is skipped, and nothing is
 * written for it.
 *
 * The answer never changes once the row is visible (the event commits with
 * the row; events are append-only; a run id can't be reused, migration 026),
 * so it is kept per process (ProposalVerdicts): junk is checked once, not on
 * every poll. The ring can only change with a restart.
 */
import type { KeyRing } from '../config';
import { performance } from 'node:perf_hooks';
import { chainedEventFromRow, eventHashProblem } from './chain';
import { alertOnce } from './alerts';
import type { EventRow, Queryable } from './proof';
import { loadEventsAt, toLoc } from './eventReads';

export interface RunRef { id: string; correlation_id: string }

/**
 * Verdicts by run, per process. Bounded at `max` entries in two generations:
 * when the newer one is full, the older one is dropped and the newer one
 * becomes the older (a verdict found in the older one moves back to the newer
 * one). Dropping only costs re-checks, and a long walk never drops every
 * verdict at once.
 */
export class ProposalVerdicts {
  private cur = new Map<string, boolean>();
  private old = new Map<string, boolean>();
  private readonly half: number;
  constructor(max = 500_000) { this.half = Math.max(1, Math.floor(max / 2)); }
  get(r: RunRef): boolean | undefined {
    const v = this.cur.get(r.id);
    if (v !== undefined) return v;
    const o = this.old.get(r.id);
    if (o !== undefined) this.set(r, o);
    return o;
  }
  set(r: RunRef, ok: boolean): void {
    if (!this.cur.has(r.id) && this.cur.size >= this.half) {
      this.old = this.cur;
      this.cur = new Map();
    }
    this.cur.set(r.id, ok);
  }
  get size(): number { return this.cur.size + this.old.size; }
}

/** The process's verdicts (shared by every path in this gateway instance). */
export const processVerdicts = new ProposalVerdicts();

/** Runs checked per query. */
const CHECK_CHUNK = 1000;
/** Run ids named in one junk report line. */
const JUNK_IDS_REPORTED = 5;

/**
 * Verdicts for `runs`, checking at most `budget` runs not yet known (the rest
 * stay undefined). Junk found here is reported in one line per call, naming a
 * few run ids and the count (security alert).
 */
/** Where checkProposals spent its time (added to, across calls). */
export interface CheckTiming {
  /** Runs checked (not already known). */
  checked: number;
  /** Finding each run's first proposed event (seq_no, size). */
  locateMs: number;
  located: number;
  /** Loading those events (byte-bounded queries). */
  loadMs: number;
  loaded: number;
  /** Checking their HMACs. */
  verifyMs: number;
}

export const newCheckTiming = (): CheckTiming => ({ checked: 0, locateMs: 0, located: 0, loadMs: 0, loaded: 0, verifyMs: 0 });

export async function checkProposals(
  db: Queryable, keys: KeyRing<string>, runs: readonly RunRef[],
  opts: { site: string; verdicts?: ProposalVerdicts; budget?: number; timing?: CheckTiming },
): Promise<{ verdict: Map<string, boolean>; checked: number }> {
  const t = opts.timing ?? newCheckTiming();
  const verdicts = opts.verdicts ?? processVerdicts;
  const verdict = new Map<string, boolean>();
  const todo: RunRef[] = [];
  for (const r of runs) {
    const v = verdicts.get(r);
    if (v !== undefined) verdict.set(r.id, v);
    else if (todo.length < (opts.budget ?? Infinity)) todo.push(r);
  }
  if (todo.length === 0) return { verdict, checked: 0 };

  const junk: string[] = [];
  for (let i = 0; i < todo.length; i += CHECK_CHUNK) {
    const part = todo.slice(i, i + CHECK_CHUNK);
    t.checked += part.length;
    // Locate each run's first proposed event, then load them in bounded queries (src/audit/eventReads.ts).
    let t0 = performance.now();
    const { rows: found } = await db.query<{ seq_no: string; byte_size: string | null }>(
      `SELECT e.seq_no, e.byte_size FROM unnest($1::uuid[]) AS r(id)
         CROSS JOIN LATERAL (SELECT seq_no, byte_size FROM public.audit_events
                              WHERE action_run_id = r.id AND event_type = 'proposed'
                              ORDER BY seq_no LIMIT 1) e`,
      [part.map(r => r.id)]);
    t.locateMs += performance.now() - t0;
    t.located += found.length;
    t0 = performance.now();
    const rows = await loadEventsAt<EventRow>(db, found.map(toLoc));
    t.loadMs += performance.now() - t0;
    t.loaded += rows.length;
    t0 = performance.now();
    const ok = new Set<string>();
    const byId = new Map(part.map(r => [r.id, r]));
    for (const row of rows) {
      const e = chainedEventFromRow(row);
      const run = byId.get(e.actionRunId ?? '');
      if (!run || ok.has(run.id) || eventHashProblem(e, keys) !== null) continue;
      ok.add(run.id);
    }
    t.verifyMs += performance.now() - t0;
    for (const r of part) {
      const v = ok.has(r.id);
      verdicts.set(r, v);
      verdict.set(r.id, v);
      if (!v) junk.push(r.id);
    }
  }
  if (junk.length > 0) {
    alertOnce(`junkruns:${opts.site}:${junk[0]}:${junk.length}`, {
      step: 'run_unverified_skipped', site: opts.site, count: junk.length, runIds: junk.slice(0, JUNK_IDS_REPORTED),
    }, 'runs with no verified proposed event were skipped: the gateway did not write them (remove them with recover-runs)');
  }
  return { verdict, checked: todo.length };
}

/** Runs walked per query by walkVerified. */
const WALK_CHUNK = 2000;
/** At most this many rows walked per call (ids only). */
export const WALK_MAX = 200_000;

/**
 * Walks the runs in `state` (plus `extraWhere`, SQL over action_runs with
 * parameters from $3 on) in id order, in chunks (index action_runs_state_id),
 * and returns up to `want` ids that have a verified proposal. Known junk costs
 * one index row each: no query of its own, no lock, no write. Stops after
 * WALK_MAX rows.
 */
export async function walkVerified(
  db: Queryable, keys: KeyRing<string>, state: string, extraWhere: string, extraParams: unknown[], want: number,
  opts: { site: string; verdicts?: ProposalVerdicts },
): Promise<string[]> {
  const out: string[] = [];
  const verdicts = opts.verdicts ?? processVerdicts;
  let after = '00000000-0000-0000-0000-000000000000';
  for (let walked = 0; walked < WALK_MAX && out.length < want;) {
    const { rows } = await db.query<RunRef>(
      `SELECT id, correlation_id FROM action_runs
        WHERE current_state = $2 AND id > $1::uuid ${extraWhere}
        ORDER BY id LIMIT ${WALK_CHUNK}`,
      [after, state, ...extraParams]);
    if (rows.length === 0) break;
    walked += rows.length;
    after = rows[rows.length - 1]!.id;
    const { verdict } = await checkProposals(db, keys, rows, { site: opts.site, verdicts });
    for (const r of rows) {
      if (verdict.get(r.id) === true) out.push(r.id);
      if (out.length >= want) break;
    }
    if (rows.length < WALK_CHUNK) break;
  }
  return out;
}
