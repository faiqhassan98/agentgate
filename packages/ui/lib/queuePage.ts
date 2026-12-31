import { assertOk } from './fetchJson';
import type { QueueRun } from '@/components/queue/RunRow';

/** First page of the approval queue. Shared by the Queue table and the sidebar count (one cache entry). */
export const QUEUE_URL = '/api/runs?state=pending_approval&limit=25';
/** Matches limit=25 above: a next page means "25+". */
export const QUEUE_PAGE_SIZE = 25;

export interface RunsResponse {
  runs: QueueRun[];
  next_cursor: string | null;
  /** Rows in the list's states the gateway can't verify (inserted into its database directly): hidden. */
  unverified_hidden?: number;
  /** false: at least unverified_hidden (the gateway hasn't checked every row yet). */
  unverified_hidden_exact?: boolean;
  /** Rows the gateway hasn't told apart yet: neither hidden nor listed, so the list may be missing runs. */
  unverified_unchecked?: number;
  /** The page stopped before it was full; next_cursor continues it. */
  scan_stopped_early?: boolean;
  /**
   * The list may be missing runs: the gateway's run index is still being built, or rows changed
   * under the page faster than it could re-read them. next_cursor is then never null.
   */
  incomplete?: boolean;
  /** Lists served from the run index: its state, and whether it is behind the audit log. */
  run_index?: { state: string; behind: boolean };
}

/** One page plus the timing of the request that fetched it, for that page's TTL countdowns. */
export interface RunsPage {
  data: RunsResponse;
  serverDate: string | null;
  fetchStart: number;
  clientReceiveTime: number;
}

export async function fetchRunsPage(url: string): Promise<RunsPage> {
  const fetchStart = Date.now();
  const res = await assertOk(await fetch(url));
  const clientReceiveTime = Date.now();
  const serverDate = res.headers.get('date');
  const data = await res.json() as RunsResponse;
  return { data, serverDate, fetchStart, clientReceiveTime };
}
