import { fetchJsonShared } from './fetchJson';

export interface HistoryRun {
  id: string;
  correlation_id: string;
  tool_name: string;
  actor_id: string;
  current_state: string;
  risk_tier: 1 | 2 | 3;
  ttl_expires_at: string | null;
  created_at: string;
  updated_at: string;
  approved_by: string | null;
  quorum_threshold?: number;
  votes_so_far?: number;
  /** owner/repo etc. from plain audit fields only; null when not shown in plain text. */
  target?: string | null;
  /** Approver for approved runs, rejecting approver for REJECTED_BY_APPROVER; else null. */
  decided_by?: string | null;
  /** Time of the approved/rejected event; null when the run had no such decision. */
  decided_at?: string | null;
  /** The run's binding hash (approver-only); a receipt's binding_hash must equal it. */
  payload_hash?: string;
  /** false: the gateway can't prove this run from its audit log, or its row says something else. */
  verified?: boolean;
}

export interface HistoryResponse {
  runs: HistoryRun[];
  next_cursor: string | null;
  /** As RunsResponse (lib/queuePage.ts): hidden rows the gateway can't verify. */
  unverified_hidden?: number;
  unverified_hidden_exact?: boolean;
  unverified_unchecked?: number;
  scan_stopped_early?: boolean;
}

/** Outcome chips. Each maps to the /runs `state` parameter; All is today's list (no executing). */
export const OUTCOME_CHIPS = [
  { id: 'all', label: 'All', states: ['approved', 'rejected', 'blocked', 'expired', 'failed', 'executed', 'outcome_unknown'] },
  { id: 'executed', label: 'Executed', states: ['executed'] },
  { id: 'approved', label: 'Approved', states: ['approved'] },
  { id: 'rejected', label: 'Rejected', states: ['rejected'] },
  { id: 'blocked', label: 'Blocked', states: ['blocked'] },
  { id: 'expired', label: 'Expired', states: ['expired'] },
  { id: 'failed', label: 'Failed', states: ['failed'] },
  { id: 'outcome_unknown', label: 'Outcome unknown', states: ['outcome_unknown'] },
] as const;

export type OutcomeChip = typeof OUTCOME_CHIPS[number]['id'];

export const HISTORY_PAGE_SIZE = 25;
/** Page 1, where new decisions land. */
export const HISTORY_REFRESH_MS = 10_000;
/** Every loaded page (a run that changed state further down). */
export const HISTORY_FULL_REFRESH_MS = 60_000;

export function historyUrl(chip: OutcomeChip, cursor?: string): string {
  const def = OUTCOME_CHIPS.find(c => c.id === chip) ?? OUTCOME_CHIPS[0];
  const url = `/api/runs?state=${def.states.join(',')}&sort=updated_at_desc&limit=${HISTORY_PAGE_SIZE}`;
  return cursor ? `${url}&cursor=${encodeURIComponent(cursor)}` : url;
}

export const fetchHistoryPage = (url: string) => fetchJsonShared<HistoryResponse>(url);

/** When the run's decision was made; runs with no approve/reject decision show updated_at. */
export function decisionTime(run: HistoryRun): string {
  return run.decided_at ?? run.updated_at;
}

// ---------------------------------------------------------------------------
// Stable live list
// ---------------------------------------------------------------------------

/** The server's sort key: (updated_at, id) descending. */
function after(a: HistoryRun, b: HistoryRun): boolean {
  if (a.updated_at !== b.updated_at) return a.updated_at > b.updated_at;
  return a.id > b.id;
}

/**
 * Keeps the History list steady while it refreshes:
 * - a row keeps the place where it first appeared;
 * - a run not seen before goes just above the first row on screen that is
 *   older than it: new decisions on top, Load more at the bottom, and newer
 *   decisions that arrive in two parts (page 1 polled first, later pages at
 *   the full refresh) still end up together, in order, above the older rows;
 * - a row already shown takes the latest data the server sent for it;
 * - a row the server no longer returns stays (with its last data) when newer
 *   decisions pushed it past the loaded pages. It only leaves a single-state
 *   chip when its state is known to have changed: it was inside the range the
 *   loaded pages cover, yet the server left it out.
 * One instance per chip; a chip change starts a fresh list.
 */
export class StableHistory {
  /** Ids in display order. */
  private order: string[] = [];
  private known = new Map<string, HistoryRun>();

  constructor(private readonly singleState: boolean) {}

  merge(pages: HistoryResponse[] | undefined): HistoryRun[] {
    const fetched: HistoryRun[] = [];
    const inFetch = new Set<string>();
    for (const page of pages ?? []) {
      for (const run of page.runs) {
        if (inFetch.has(run.id)) continue;
        inFetch.add(run.id);
        fetched.push(run);
      }
    }

    // Newest first, so each new run lands below the new ones placed before it.
    const fresh = fetched.filter(r => !this.known.has(r.id)).sort((a, b) => (after(a, b) ? -1 : after(b, a) ? 1 : 0));
    for (const r of fresh) {
      const at = this.order.findIndex(id => after(r, this.known.get(id)!));
      if (at === -1) this.order.push(r.id);
      else this.order.splice(at, 0, r.id);
      this.known.set(r.id, r);
    }
    for (const r of fetched) this.known.set(r.id, r);

    if (this.singleState && pages && pages.length > 0) {
      const hasMore = pages[pages.length - 1]!.next_cursor !== null;
      const last = fetched[fetched.length - 1];
      for (const [id, run] of this.known) {
        if (inFetch.has(id)) continue;
        // Inside the covered range (or everything was loaded) but missing: its
        // state is no longer this chip's state.
        const covered = !hasMore || (last !== undefined && after(run, last));
        if (covered) this.known.delete(id);
      }
      this.order = this.order.filter(id => this.known.has(id));
    }

    return this.order.map(id => this.known.get(id)!);
  }
}
