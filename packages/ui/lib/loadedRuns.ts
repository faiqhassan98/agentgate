/**
 * The runs Queue and History have already loaded in this tab, for the command
 * palette's "find a run". GET /runs has no search, so this is the only text
 * search available: it covers loaded pages only, never the whole history.
 * Also carries "open this run" requests from the palette to the table that
 * owns the row, so no URL parameter (and no extra fetch) is needed.
 */

export type RunSource = 'queue' | 'history';

export interface LoadedRun {
  source: RunSource;
  correlation_id: string;
  tool_name: string;
  actor_id: string;
  target: string | null;
  current_state: string;
}

const loaded: Record<RunSource, LoadedRun[]> = { queue: [], history: [] };
let pendingOpen: { source: RunSource; correlationId: string } | null = null;
const listeners = new Set<() => void>();

/**
 * Called by a table whenever its loaded rows change. Queue clears its rows on
 * unmount (publish []): its "pending approval" is only true while the table is
 * live-refreshing, and the run may be decided elsewhere after you leave.
 */
export function publishLoadedRuns(source: RunSource, runs: LoadedRun[]): void {
  loaded[source] = runs;
}

/**
 * Queue rows first, then History, one entry per run. When both hold a run,
 * History's wins: a decided run never goes back to pending, so its state is
 * the newer one.
 */
export function loadedRuns(): LoadedRun[] {
  const inHistory = new Set(loaded.history.map(r => r.correlation_id));
  return [...loaded.queue.filter(r => !inHistory.has(r.correlation_id)), ...loaded.history];
}

const MAX_RESULTS = 8;

/** Case-insensitive substring match on tool, agent, target and run ID. Empty query → nothing. */
export function searchLoadedRuns(query: string): LoadedRun[] {
  const q = query.trim().toLowerCase();
  if (q.length < 2) return [];
  const seen = new Set<string>();
  const out: LoadedRun[] = [];
  for (const r of loadedRuns()) {
    if (seen.has(r.correlation_id)) continue;
    const hay = [r.tool_name, r.actor_id, r.target ?? '', r.correlation_id].map(v => v.toLowerCase());
    if (hay.some(v => v.includes(q))) {
      seen.add(r.correlation_id);
      out.push(r);
      if (out.length === MAX_RESULTS) break;
    }
  }
  return out;
}

export function findLoadedRun(correlationId: string): LoadedRun | null {
  return loadedRuns().find(r => r.correlation_id === correlationId) ?? null;
}

/** Ask the owning table to open this run's panel (now, or once it mounts). */
export function requestOpenRun(source: RunSource, correlationId: string): void {
  pendingOpen = { source, correlationId };
  listeners.forEach(l => l());
}

/** The run the palette asked this table to open, if any. Left pending until the row is loaded. */
export function pendingOpenFor(source: RunSource): string | null {
  return pendingOpen?.source === source ? pendingOpen.correlationId : null;
}

export function clearOpenRequest(): void {
  pendingOpen = null;
}

export function subscribeOpenRequests(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** Tests only. */
export function resetLoadedRuns(): void {
  loaded.queue = [];
  loaded.history = [];
  pendingOpen = null;
}
