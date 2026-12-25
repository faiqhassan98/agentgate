import { assertOk } from './fetchJson';
import type { QueueRun } from '@/components/queue/RunRow';

/** First page of the approval queue. Shared by the Queue table and the sidebar count (one cache entry). */
export const QUEUE_URL = '/api/runs?state=pending_approval&limit=25';
/** Matches limit=25 above: a next page means "25+". */
export const QUEUE_PAGE_SIZE = 25;

export interface RunsResponse {
  runs: QueueRun[];
  next_cursor: string | null;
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
