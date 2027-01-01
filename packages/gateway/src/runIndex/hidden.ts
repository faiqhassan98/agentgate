/**
 * How many rows of a list served from the run index the gateway never wrote
 * ("hidden"), and how many it can't tell yet ("unchecked").
 *
 * One answer describes one moment:
 *  - synchronously, the index's entries (all of them: every entry is a genuine
 *    run) and its watermark (the last audit event it followed) are captured;
 *  - then one SQL statement (one snapshot) reads the state's rows up to a cap, the
 *    chain head, the stored hash at the watermark, and the runs named by 'proposed'
 *    events after it (at most RECENT_SPAN events on);
 *  - every number comes from that one set of rows (classifyRows).
 * A row is
 *  - genuine: an entry, or known to have a verified proposal;
 *  - hidden:  known to have none; or, when the capture accounts for every proposal up
 *             to the snapshot (`complete`), no entry and not proposed since the
 *             watermark: had the gateway written it, the index would hold it;
 *  - unchecked: anything else. It is never called hidden, so a genuine run the index
 *             hasn't reached is not reported as junk.
 * Complete needs all of: the index is built, the event at the watermark is still the
 * one it followed (not a restored database), and the head is within RECENT_SPAN of
 * it. Otherwise only a failed check makes a row hidden.
 *
 * Unchecked rows are checked (src/audit/proposals.ts, which remembers the answers),
 * the most recently proposed first, at most CHECK_RUNS runs and CHECK_BYTES of events
 * per computation; the rest stay unchecked until the next one.
 *
 * The finished answer is kept `ttlMs` per state, with one computation in flight
 * shared by concurrent requests. Nothing else is kept, so no answer mixes moments.
 */
import { performance } from 'node:perf_hooks';
import type { Pool } from 'pg';
import type { KeyRing } from '../config';
import { orderedScan } from '../db/orderedScan';
import { shielded } from '../db/readAbort';
import { checkProposals, processVerdicts, type ProposalVerdicts } from '../audit/proposals';
import type { RunIndex } from './index';
import type { HintState } from './classify';

/** Events after the watermark looked at for recently proposed runs. */
export const RECENT_SPAN = 10_000;
/** Proposal checks per computation: runs, and bytes of events. */
export const CHECK_RUNS = 1000;
export const CHECK_BYTES = 32 * 1024 * 1024;

export interface HiddenAnswer {
  /** Rows the gateway never wrote (a lower bound unless exact). */
  hidden: number;
  /** Rows (among those counted) not yet told apart. */
  unchecked: number;
  /** Every row in the state was counted and told apart. */
  exact: boolean;
  /** The event at the index's watermark is gone or another one: the database was restored to an earlier point. */
  rewound: boolean;
}

export interface Snapshot {
  /** The rows in the state, up to the cap. */
  rows: readonly string[];
  /** The index's entries at the capture. */
  entries: ReadonlySet<string>;
  /** Runs named by a 'proposed' event after the watermark (null: not known completely). */
  recent: ReadonlySet<string> | null;
}

/**
 * Pure: whether the index at its watermark, plus the proposals after it, account for
 * every proposal up to the snapshot (complete), and whether the database was restored
 * to before the watermark (rewound). `at`: what the snapshot holds.
 */
export function coverage(
  index: { watermark: { seq: number; hash: string } | null; built: boolean },
  at: { head: number; hashAtWatermark: string | null }, span: number,
): { complete: boolean; rewound: boolean } {
  const w = index.watermark;
  if (w === null) return { complete: false, rewound: false };
  const rewound = at.head < w.seq || (w.seq > 0 && at.hashAtWatermark !== w.hash);
  return { rewound, complete: index.built && !rewound && at.head <= w.seq + span };
}

/** Pure: each row once, in exactly one group. */
export function classifyRows(s: Snapshot, verdict: (id: string) => boolean | undefined): { genuine: number; hidden: number; unchecked: string[] } {
  let genuine = 0;
  let hidden = 0;
  const unchecked: string[] = [];
  for (const id of s.rows) {
    if (s.entries.has(id)) { genuine++; continue; }
    const v = verdict(id);
    if (v === true) genuine++;
    else if (v === false) hidden++;
    else if (s.recent !== null && !s.recent.has(id)) hidden++;
    else unchecked.push(id);
  }
  return { genuine, hidden, unchecked };
}

export interface HiddenOptions {
  keys: KeyRing<string>;
  /** Rows counted beyond the entries hinted to the state. */
  capOverHinted: number;
  verdicts?: ProposalVerdicts;
  recentSpan?: number;
  checkRuns?: number;
  checkBytes?: number;
}

/** One computation (see the top). */
export async function computeHidden(pool: Pool, index: RunIndex, state: HintState, o: HiddenOptions): Promise<HiddenAnswer> {
  const verdicts = o.verdicts ?? processVerdicts;
  const span = o.recentSpan ?? RECENT_SPAN;
  // No await between these: one moment of the index.
  const { entries, watermark, built } = index.capture();
  const cap = index.store.countInState(state) + o.capOverHinted;

  const w = watermark?.seq ?? 0;
  const { rows } = await orderedScan<{ ids: string | null; head: string | null; w_hash: string | null; recent: string | null }>(pool,
    // Oldest first (index action_runs_state_created): close to the order the rows are stored in, whatever ids they have.
    // (event_type || ''): no index can serve that condition, so the events are found by their seq_no range (audit_events_pkey).
    // Plain event_type = 'proposed' lets audit_events_proposed_idem in, where seq_no comes last: without column statistics
    // PostgreSQL chose it, and read every 'proposed' event there is.
    `SELECT (SELECT string_agg(r.id::text, ',') FROM (SELECT id FROM action_runs WHERE current_state = $1 ORDER BY created_at, id LIMIT $2) r) AS ids,
            (SELECT h.seq_no FROM public.audit_chain_head h WHERE h.id = 1) AS head,
            (SELECT e.event_hash FROM public.audit_events e WHERE e.seq_no = $3::bigint) AS w_hash,
            (SELECT string_agg(DISTINCT e.action_run_id::text, ',') FROM public.audit_events e
              WHERE $5 AND e.seq_no > $3::bigint AND e.seq_no <= $4::bigint AND (e.event_type || '') = 'proposed') AS recent`,
    [state, cap, w, w + span, watermark !== null]);
  const r = rows[0]!;
  const list = (s: string | null): string[] => (s === null ? [] : s.split(','));
  const { complete, rewound } = coverage({ watermark, built }, { head: Number(r.head ?? 0), hashAtWatermark: r.w_hash }, span);
  const recent = new Set(list(r.recent));
  const snap: Snapshot = { rows: list(r.ids), entries, recent: complete ? recent : null };

  const known = (id: string) => verdicts.get({ id, correlation_id: '' });
  const first = classifyRows(snap, known);
  let out = first;
  if (first.unchecked.length > 0) {
    const order = [...first.unchecked.filter(id => recent.has(id)), ...first.unchecked.filter(id => !recent.has(id))];
    const { verdict } = await checkProposals(pool, o.keys, order.map(id => ({ id, correlation_id: '' })), {
      site: 'runs_list', verdicts, budget: o.checkRuns ?? CHECK_RUNS, maxBytes: o.checkBytes ?? CHECK_BYTES,
    });
    // A row's proposal commits with the row, so a check made after the snapshot holds for it too.
    out = classifyRows(snap, id => verdict.get(id) ?? known(id));
  }
  // At the cap only the state's oldest rows were read, so the count is a lower bound: the same one every time.
  const capped = snap.rows.length >= cap;
  return {
    hidden: capped ? Math.min(out.hidden, o.capOverHinted) : out.hidden, unchecked: out.unchecked.length,
    exact: !capped && out.unchecked.length === 0, rewound,
  };
}

/** Finished answers per index and state, kept `ttlMs`; one computation in flight per state, whichever of its callers leave. */
export class HiddenCache {
  private readonly done = new Map<HintState, { answer: HiddenAnswer; at: number }>();
  private readonly running = new Map<HintState, Promise<HiddenAnswer>>();
  constructor(private readonly ttlMs: number) {}

  get(state: HintState, compute: () => Promise<HiddenAnswer>): Promise<HiddenAnswer> {
    const d = this.done.get(state);
    if (d && performance.now() - d.at < this.ttlMs) return Promise.resolve(d.answer);
    const r = this.running.get(state);
    if (r) return r;
    const p = shielded(compute)
      .then(answer => { this.done.set(state, { answer, at: performance.now() }); return answer; })
      .finally(() => this.running.delete(state));
    this.running.set(state, p);
    return p;
  }
}
