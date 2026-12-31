'use client';

import useSWR, { useSWRConfig } from 'swr';
import useSWRInfinite from 'swr/infinite';
import { useEffect, useMemo, useRef, useState } from 'react';
import { RunRow, type QueueRun } from './RunRow';
import { QUEUE_URL, fetchRunsPage, type RunsPage } from '@/lib/queuePage';
import { UnverifiedBanner } from '@/components/ui/UnverifiedBanner';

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
import { usePoll } from '@/lib/usePoll';
import { usePointerFocusHold } from '@/lib/useHold';
import { retryButtonIn } from '@/lib/focus';
import { publishLoadedRuns } from '@/lib/loadedRuns';
import { useOpenRequests } from '@/lib/useOpenRequests';
import { blockedBannerText, blockedToolNames } from '@/lib/blockedTools';

interface CatalogTool {
  name: string;
  action_class?: string;
  blocked_no_allowlist?: boolean;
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
  const blockedTools = data ? blockedToolNames(data.tools) : [];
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

/** A row on screen: `departed` when the run has left the queue but is held in place. */
interface DisplayRow extends QueueRow { departed: boolean }

/** Page 1 (and the open run's page) refresh this often. */
export const QUEUE_REFRESH_MS = 5000;
/** Every loaded page refreshes this often, so a run that leaves a later page is caught. */
export const QUEUE_FULL_REFRESH_MS = 30_000;

/**
 * Which pages a 5-second refresh re-fetches: page 1; any page whose key moved
 * because the page before it changed (it has no cached copy yet); and the page
 * holding the open run, so its panel stays current wherever it is. Page keys
 * always come from the freshly read page before, so pages never skip or repeat
 * runs when an earlier page shrinks.
 */
export function pagesToRefresh(openId: string | null) {
  return (page: RunsPage | undefined, key: unknown): boolean =>
    page === undefined
    || key === QUEUE_URL
    || (openId !== null && page.data.runs.some(r => r.correlation_id === openId));
}

/** Keyset order of the queue: (created_at, id) ascending. */
function queueOrderKey(run: Run): string {
  return `${run.created_at}|${run.id}`;
}

/**
 * The rows to show. Normally just the queue. While the pointer is over the
 * table or focus is in it, a run that has left keeps its place, marked "No
 * longer pending", so no row moves under the pointer or loses focus. New runs
 * always append at the end (keyset order), never held back. A run that is
 * missing only because it now falls past the loaded pages is still pending:
 * it keeps its place unmarked (Load more shows it again once released).
 */
function useDisplayRows(rows: QueueRow[], holding: boolean, hasMore: boolean): DisplayRow[] {
  const prev = useRef<DisplayRow[]>([]);
  return useMemo(() => {
    let out: DisplayRow[];
    if (!holding) {
      out = rows.map(r => ({ ...r, departed: false }));
    } else {
      const fresh = new Map(rows.map(r => [r.run.id, r]));
      const last = rows.length > 0 ? queueOrderKey(rows[rows.length - 1]!.run) : null;
      const pastLoaded = (run: Run) => hasMore && last !== null && queueOrderKey(run) > last;
      const seen = new Set<string>();
      out = [];
      for (const p of prev.current) {
        const f = fresh.get(p.run.id);
        out.push(f ? { ...f, departed: false } : { ...p, departed: !pastLoaded(p.run) });
        seen.add(p.run.id);
      }
      for (const r of rows) if (!seen.has(r.run.id)) out.push({ ...r, departed: false });
    }
    prev.current = out;
    return out;
  }, [rows, holding, hasMore]);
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
const RUN_NOUN = ['action', 'actions'] as const;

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

  // Refreshes are driven below (usePoll), page by page. SWR's own retry,
  // focus and reconnect refreshes are off: they would re-read only cached
  // pages and clear a real error without asking the gateway. Load more
  // fetches only the new page.
  const { data: pages, error: runsError, isLoading, size, setSize, mutate: retryRuns } = useSWRInfinite<RunsPage>(
    queueKey,
    fetchRunsPage,
    { revalidateFirstPage: false, revalidateOnFocus: false, revalidateOnReconnect: false, shouldRetryOnError: false },
  );

  const openIdRef = useRef<string | null>(null);
  openIdRef.current = selectedRun?.correlation_id ?? null;
  const ticks = useRef(0);
  usePoll(() => {
    ticks.current += 1;
    const full = ticks.current % Math.round(QUEUE_FULL_REFRESH_MS / QUEUE_REFRESH_MS) === 0;
    void retryRuns(undefined, { revalidate: full ? true : pagesToRefresh(openIdRef.current), populateCache: false }).catch(() => {});
  }, QUEUE_REFRESH_MS);

  const rows = useMemo(() => flattenPages(pages), [pages]);
  const runs = useMemo(() => rows.map(r => r.run), [rows]);
  const nextCursor = pages?.[pages.length - 1]?.data.next_cursor ?? null;
  // The last page stopped before it was full: Load more continues the gateway's check.
  const stoppedEarly = pages?.[pages.length - 1]?.data.scan_stopped_early === true;
  // A page may be missing runs (the gateway's run index is still being built, or rows changed under it).
  const incomplete = pages?.some(p => p.data.incomplete === true) === true;
  const building = pages?.some(p => p.data.run_index?.state === 'building') === true;
  // A page was asked for (Load more) but isn't there: still loading, or it failed.
  const morePending = pages !== undefined && pages.length > 0 && pages.length < size && nextCursor !== null;
  const loadMoreFailed = runsError !== undefined && morePending;

  const rootRef = useRef<HTMLDivElement>(null);
  const holding = usePointerFocusHold(rootRef);
  const display = useDisplayRows(rows, holding, nextCursor !== null);
  const loadMore = useLoadMore({
    containerRef: rootRef, itemSelector: ROW_OPENER, count: display.length, shownCount: rows.length,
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
    openIndexRef.current = display.findIndex(r => r.run.correlation_id === run.correlation_id);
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
    // Anything may have changed while the panel was open: re-read every loaded page.
    void retryRuns();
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

  const catalogToo = catalogError !== undefined ? ' The tool catalog didn’t load either.' : '';
  function retryBoth() {
    void retryRuns();
    if (catalogError !== undefined) retryCatalog();
  }

  return (
    <div ref={rootRef} data-hold-root>
      <p role="status" className="sr-only" data-load-more-status>{loadMore.announcement}</p>
      {/* One box per outage: while the queue's own box is up, it also covers the
          catalog (and its Retry reloads both). */}
      {catalogError !== undefined && runsError === undefined && (
        <LoadError
          compact
          title="Couldn’t load the tool catalog."
          error={catalogError}
          onRetry={retryCatalog}
          focusTarget={afterRetry}
        />
      )}

      {runsError !== undefined && runs.length > 0 && (
        <LoadError
          compact
          title={(loadMoreFailed
            ? 'Couldn’t load more actions.'
            : 'Couldn’t refresh the queue. Showing the last loaded actions.') + catalogToo}
          error={runsError}
          onRetry={retryBoth}
          focusTarget={afterRetry}
        />
      )}

      <UnverifiedBanner counts={pages?.[0]?.data} where="queue" />
      {incomplete && runsError === undefined && (
        <p role="status" data-queue-incomplete className="mb-4 text-sm text-fg-muted">
          {building
            ? 'This list may be incomplete: the gateway is still indexing runs after starting. It fills in as indexing finishes.'
            : 'This list may be incomplete: runs changed while the gateway was reading it. It refreshes automatically.'}
        </p>
      )}
      {stoppedEarly && runsError === undefined && (
        <p data-scan-stopped className="mb-4 text-sm text-fg-muted">
          The gateway stopped checking rows for now: many rows it can’t verify come first. Use Check more rows to continue.
        </p>
      )}

      {/* Hidden while the catalog request fails: the cached list may be out of date. */}
      {blockedTools.length > 0 && catalogError === undefined && (
        <div data-blocked-tools className="mb-4 rounded-lg border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-warning">
          {blockedBannerText(blockedTools.length).lead}{' '}
          <span className="break-all font-mono font-medium">{blockedTools.map((t, i) => <span key={t}>{i > 0 && ', '}<SafeText text={t} /></span>)}</span>.{' '}
          {blockedBannerText(blockedTools.length).tail}
        </div>
      )}

      {/* 768–1279px: the content area is ~720px, so cells get tighter padding and
          tool / target wrap at their joints instead of scrolling sideways. */}
      <Table stack className="md:max-xl:[&_td]:px-3 md:max-xl:[&_th]:px-3" data-queue-table>
        <THead>
          <tr>
            {/* From lg up, Tool and Agent get set shares so the browser doesn't give
                all the spare width to Target and squeeze a normal tool name onto two lines. */}
            <TH className="lg:w-[28%]" data-col="tool">Tool</TH>
            <TH className="lg:w-[16%]" data-col="agent">Agent</TH>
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
                  title={`Couldn’t load the approval queue.${catalogToo}`}
                  error={runsError}
                  onRetry={retryBoth}
                  focusTarget={afterRetry}
                />
              </TD>
            </TR>
          ) : isLoading && display.length === 0 ? (
            <SkeletonRows />
          ) : display.length === 0 ? (
            <TR>
              <TD colSpan={6}>
                <EmptyState icon={QUEUE_EMPTY_ICON} title="Queue is clear" description="No actions are waiting for approval right now." />
              </TD>
            </TR>
          ) : (
            display.map(({ run, page, departed }) => (
              <RunRow
                key={run.id}
                run={run}
                departed={departed}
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
          <Button ref={loadMore.buttonRef} onClick={loadMore.onLoadMore} busy={loadMore.busy} className="min-w-28" data-load-more>
            {loadMore.busy ? 'Loading…' : stoppedEarly ? 'Check more rows' : 'Load more'}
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
          // Not for a failed Load more: the run's own page may still be current.
          refreshFailed={runsError !== undefined && !loadMoreFailed}
          // Back to the run's own row; if it has left the queue, the row that
          // took its place (else the last row; with none left, the heading).
          returnFocus={() => findRowOpener(selectedRun.correlation_id) ?? rowOpenerAt(openIndexRef.current)}
        />
      )}
    </div>
  );
}
