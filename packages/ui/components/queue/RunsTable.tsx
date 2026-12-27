'use client';

import useSWR, { useSWRConfig } from 'swr';
import useSWRInfinite from 'swr/infinite';
import { useEffect, useRef, useState } from 'react';
import { RunRow, type QueueRun } from './RunRow';
import { QUEUE_URL, fetchRunsPage, type RunsPage } from '@/lib/queuePage';

export { QUEUE_URL, fetchRunsPage, type RunsPage };
import { ActionDetailPanel } from './ActionDetailPanel';
import { LoadError } from '@/components/ui/LoadError';
import { Button } from '@/components/ui/Button';
import { SafeText } from '@/components/ui/SafeText';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/Table';
import { fetchJson } from '@/lib/fetchJson';
import { findRowOpener, isActionClass, rowOpenerAt, type ActionClass } from '@/lib/runDisplay';
import { useRowNavigation } from '@/lib/useRowNavigation';
import { useLoadMore } from '@/lib/useLoadMore';
import { retryButtonIn } from '@/lib/focus';
import { publishLoadedRuns } from '@/lib/loadedRuns';
import { useOpenRequests } from '@/lib/useOpenRequests';

interface CatalogTool {
  name: string;
  action_class?: string;
  resourceAllowlist?: string[];
}

interface CatalogResponse {
  tools: CatalogTool[];
}

function useCatalog(): {
  blockedTools: string[];
  actionClassOf: (tool: string) => ActionClass | null;
  catalogError: unknown;
  retryCatalog: () => void;
} {
  const { data, error, mutate } = useSWR<CatalogResponse>('/api/catalog', (url: string) =>
    fetchJson<CatalogResponse>(url),
    { revalidateOnFocus: false },
  );
  const blockedTools = data
    ? data.tools
      .filter(t => 'resourceAllowlist' in t && (t.resourceAllowlist ?? []).length === 0)
      .map(t => t.name)
    : [];
  // Action class by tool name, from the current catalog.
  const classes = new Map<string, ActionClass>();
  for (const t of data?.tools ?? []) if (isActionClass(t.action_class)) classes.set(t.name, t.action_class);
  return {
    blockedTools,
    actionClassOf: (tool) => classes.get(tool) ?? null,
    catalogError: error,
    retryCatalog: () => { void mutate(); },
  };
}

type Run = QueueRun;

// Oldest first, keyset cursor on (created_at, id). Page N's key comes from page
// N-1's next_cursor, and SWR rebuilds the keys from freshly fetched pages on
// every refresh, so if a run leaves page 1 the later pages shift with it.
export function queueKey(index: number, prev: RunsPage | null): string | null {
  if (index === 0) return QUEUE_URL;
  const cursor = prev?.data.next_cursor;
  return cursor ? `${QUEUE_URL}&cursor=${encodeURIComponent(cursor)}` : null;
}

interface QueueRow {
  run: Run;
  page: RunsPage;
}

/** Pages in order, each run once (first sighting wins), with the page it came from. */
function flattenPages(pages: RunsPage[] | undefined): QueueRow[] {
  const seen = new Set<string>();
  const rows: QueueRow[] = [];
  for (const page of pages ?? []) {
    for (const run of page.data.runs) {
      if (seen.has(run.id)) continue;
      seen.add(run.id);
      rows.push({ run, page });
    }
  }
  return rows;
}

const SKELETON_WIDTHS = ['w-36', 'w-24', 'w-32', 'w-12', 'w-20', 'w-10'];

function SkeletonRows() {
  return (
    <>
      {[...Array(3)].map((_, i) => (
        <TR key={i} className="border-l-4 border-l-transparent">
          {SKELETON_WIDTHS.map((w, j) => (
            <TD key={j}>
              <Skeleton className={`h-4 ${w}`} />
            </TD>
          ))}
        </TR>
      ))}
    </>
  );
}

const ROW_OPENER = '[data-row-open]';
const RUN_NOUN = ['run', 'runs'] as const;

const QUEUE_EMPTY_ICON = (
  <svg className="h-10 w-10" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
    <path strokeLinecap="round" strokeLinejoin="round" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
  </svg>
);

export function RunsTable() {
  useRowNavigation();
  const { blockedTools, actionClassOf, catalogError, retryCatalog } = useCatalog();
  const [selectedRun, setSelectedRun] = useState<Run | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const lastTimingRef = useRef<RunsPage | null>(null);
  /** Where the open run's row was, for focus return if the row has gone. */
  const openIndexRef = useRef(-1);
  const { mutate: mutateCache } = useSWRConfig();

  const { data: pages, error: runsError, isLoading, size, setSize, mutate: retryRuns } = useSWRInfinite<RunsPage>(
    queueKey,
    fetchRunsPage,
    {
      refreshInterval: 5000,
      // Runs can be decided or expire on any page, not just the first: refresh
      // every loaded page so no decided run lingers and no pending run is skipped.
      revalidateAll: true,
    },
  );

  const rows = flattenPages(pages);
  const runs = rows.map(r => r.run);
  const nextCursor = pages?.[pages.length - 1]?.data.next_cursor ?? null;
  // A page was asked for (Load more) but isn't there: still loading, or it failed.
  const morePending = pages !== undefined && pages.length > 0 && pages.length < size && nextCursor !== null;
  const loadMoreFailed = runsError !== undefined && morePending;

  const rootRef = useRef<HTMLDivElement>(null);
  const loadMore = useLoadMore({
    containerRef: rootRef, itemSelector: ROW_OPENER, count: rows.length,
    pending: morePending, failed: loadMoreFailed, load: () => void setSize(size + 1), noun: RUN_NOUN,
  });
  /** After a successful Retry: the first row, else another error's Retry (else LoadError falls back to <main>). */
  const afterRetry = () => rootRef.current?.querySelector<HTMLElement>(ROW_OPENER) ?? retryButtonIn(rootRef.current);

  // The open panel follows the latest copy of its run (votes, TTL timing). If a
  // successful refresh no longer lists it, it was decided or expired elsewhere:
  // the panel stays open with the last copy and is told so. Refreshes never
  // reorder rows (keyset order on created_at, id) and never remount the panel.
  const liveRow = selectedRun ? rows.find(r => r.run.correlation_id === selectedRun.correlation_id) : undefined;
  if (liveRow) lastTimingRef.current = liveRow.page;
  const stillQueued = liveRow !== undefined || pages === undefined || runsError !== undefined;

  function openPanel(run: Run, page: RunsPage) {
    lastTimingRef.current = page;
    openIndexRef.current = rows.findIndex(r => r.run.correlation_id === run.correlation_id);
    setSelectedRun(run);
    requestAnimationFrame(() => setPanelOpen(true));
  }

  // A run left the queue through this panel (our own final decision, or the
  // gateway said it isn't pending): refresh every loaded page and the
  // sidebar count now rather than at the next poll. Rows only drop out; the
  // keyset order is unchanged.
  function refreshQueue() {
    void retryRuns();
    void mutateCache(QUEUE_URL);
  }

  function closePanel() {
    setPanelOpen(false);
    setTimeout(() => setSelectedRun(null), 250);
  }

  // For the command palette: what's loaded here, and "open this run" requests.
  useEffect(() => {
    publishLoadedRuns('queue', runs.map(r => ({
      source: 'queue', correlation_id: r.correlation_id, tool_name: r.tool_name,
      actor_id: r.actor_id, target: r.target ?? null, current_state: 'pending_approval',
    })));
  }, [runs]);
  // Off the page, nothing refreshes these rows: drop them so the palette never shows a stale "pending approval".
  useEffect(() => () => publishLoadedRuns('queue', []), []);
  useOpenRequests('queue', rows, r => r.run.correlation_id, r => openPanel(r.run, r.page));

  return (
    <div ref={rootRef}>
      <p role="status" className="sr-only" data-load-more-status>{loadMore.announcement}</p>
      {catalogError !== undefined && (
        <LoadError
          compact
          title="Could not load the tool catalog."
          error={catalogError}
          onRetry={retryCatalog}
          focusTarget={afterRetry}
        />
      )}

      {runsError !== undefined && runs.length > 0 && (
        <LoadError
          compact
          title={loadMoreFailed
            ? 'Could not load more runs.'
            : 'Could not refresh the queue. Showing the last loaded results.'}
          error={runsError}
          onRetry={() => { void retryRuns(); }}
          focusTarget={afterRetry}
        />
      )}

      {blockedTools.length > 0 && (
        <div className="mb-4 rounded-lg border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-warning">
          The following tools have no allowlisted resources and will block every write/destructive
          action:{' '}
          <span className="font-mono font-medium">{blockedTools.map((t, i) => <span key={t}>{i > 0 && ', '}<SafeText text={t} /></span>)}</span>.{' '}
          Add entries to <code className="font-mono">config/tools.json</code> to allow specific resources.
        </div>
      )}

      {/* 768–1279px: the content area is ~720px, so cells get tighter padding and
          tool / target wrap at their joints instead of scrolling sideways. */}
      <Table stack className="md:max-xl:[&_td]:px-3 md:max-xl:[&_th]:px-3" data-queue-table>
        <THead>
          <tr>
            <TH>Tool</TH>
            <TH>Agent</TH>
            <TH>Target</TH>
            <TH>Risk</TH>
            <TH>Time left</TH>
            <TH>Votes</TH>
          </tr>
        </THead>
        <TBody>
          {runsError !== undefined && runs.length === 0 ? (
            <TR>
              <TD colSpan={6}>
                <LoadError
                  title="Could not load the approval queue."
                  error={runsError}
                  onRetry={() => { void retryRuns(); }}
                  focusTarget={afterRetry}
                />
              </TD>
            </TR>
          ) : isLoading && runs.length === 0 ? (
            <SkeletonRows />
          ) : runs.length === 0 ? (
            <TR>
              <TD colSpan={6}>
                <EmptyState icon={QUEUE_EMPTY_ICON} title="Queue is clear" description="No actions are pending approval right now" />
              </TD>
            </TR>
          ) : (
            rows.map(({ run, page }) => (
              <RunRow
                key={run.id}
                run={run}
                actionClass={actionClassOf(run.tool_name)}
                serverDate={page.serverDate}
                fetchStart={page.fetchStart}
                clientReceiveTime={page.clientReceiveTime}
                isSelected={selectedRun?.correlation_id === run.correlation_id}
                onClick={() => openPanel(run, page)}
              />
            ))
          )}
        </TBody>
      </Table>

      {nextCursor && runsError === undefined && (
        <div className="mt-4 flex justify-center">
          <Button ref={loadMore.buttonRef} onClick={loadMore.onLoadMore} busy={loadMore.busy} data-load-more>
            {loadMore.busy ? 'Loading…' : 'Load more'}
          </Button>
        </div>
      )}

      {selectedRun && (
        <ActionDetailPanel
          key={selectedRun.correlation_id}
          run={liveRow?.run ?? selectedRun}
          timing={liveRow?.page ?? lastTimingRef.current}
          stillQueued={stillQueued}
          isOpen={panelOpen}
          onClose={closePanel}
          onQueueChanged={refreshQueue}
          // Back to the run's own row; if it has left the queue, the row that
          // took its place (else the last row; with none left, the heading).
          returnFocus={() => findRowOpener(selectedRun.correlation_id) ?? rowOpenerAt(openIndexRef.current)}
        />
      )}
    </div>
  );
}
