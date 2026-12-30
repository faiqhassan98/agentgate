'use client';

import useSWR from 'swr';
import useSWRInfinite from 'swr/infinite';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { HistoryDetailPanel } from './HistoryDetailPanel';
import { LoadError } from '@/components/ui/LoadError';
import { UnverifiedBanner } from '@/components/ui/UnverifiedBanner';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { ChipGroup } from '@/components/ui/ChipGroup';
import { EmptyState } from '@/components/ui/EmptyState';
import { Shimmer } from '@/components/ui/Shimmer';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/Table';
import { SafeText } from '@/components/ui/SafeText';
import { safeString } from '@/lib/unsafeText';
import { cn } from '@/lib/cn';
import { formatDateTime } from '@/lib/datetime';
import {
  HISTORY_FULL_REFRESH_MS, HISTORY_REFRESH_MS, OUTCOME_CHIPS, StableHistory, decisionTime, fetchHistoryPage, historyUrl,
  type HistoryResponse, type HistoryRun, type OutcomeChip,
} from '@/lib/historyRuns';
import { RISK_SHORT, RISK_TONE, findRowOpener, rowOpenButton, stateTone } from '@/lib/runDisplay';
import { useRowNavigation } from '@/lib/useRowNavigation';
import { useLoadMore } from '@/lib/useLoadMore';
import { usePoll, usePollWhileFailing } from '@/lib/usePoll';
import { useHeldNew, usePointerFocusHold } from '@/lib/useHold';
import { focusEl } from '@/lib/focus';
import { NewRowsButton } from '@/components/ui/NewRowsButton';
import { publishLoadedRuns } from '@/lib/loadedRuns';
import { useOpenRequests } from '@/lib/useOpenRequests';

export type { HistoryRun } from '@/lib/historyRuns';

/**
 * SWR page keys for one chip, newest decision first, keyset cursor on
 * (updated_at, id). Page N's key comes from page N-1's next_cursor. The chip
 * is part of every key, so changing it starts again at page 1.
 */
export function historyKeyFor(chip: OutcomeChip) {
  return (index: number, prev: HistoryResponse | null): string | null => {
    if (index === 0) return historyUrl(chip);
    return prev?.next_cursor ? historyUrl(chip, prev.next_cursor) : null;
  };
}
export const historyKey = historyKeyFor('all');

const EMPTY_TEXT: Record<OutcomeChip, { title: string; description: string }> = {
  all: { title: 'No decisions yet', description: 'Approved, rejected, blocked, expired and executed actions will appear here.' },
  executed: { title: 'Nothing has executed yet', description: 'Runs that ran after approval or were allowed by policy appear here.' },
  approved: { title: 'No approved runs waiting to execute', description: 'Approved runs move to Executed or Failed once they run.' },
  rejected: { title: 'No rejected runs', description: 'Runs an approver rejected, or whose approval was refused, appear here.' },
  blocked: { title: 'No blocked runs', description: 'Runs the policy engine stopped before any approval appear here.' },
  expired: { title: 'No expired runs', description: 'Runs nobody decided on in time appear here.' },
  failed: { title: 'No failed runs', description: 'Runs that failed before or during execution appear here.' },
  outcome_unknown: { title: 'No runs with an unknown outcome', description: 'Runs whose effect the connector couldn’t confirm appear here.' },
};

const COLS = 7;

// 768–1279px: "Decided at" folds under "Decided by" so the table fits without
// sideways scrolling (at 1024px the content area is ~720px).
const WIDE_ONLY = 'md:max-xl:hidden';

function SkeletonRows() {
  const widths = ['w-36', 'w-20', 'w-28', 'w-16', 'w-24', 'w-24', 'w-12'];
  return (
    <>
      {[...Array(5)].map((_, i) => (
        <TR key={i} aria-hidden="true" data-skeleton-row>
          {widths.map((w, j) => (
            <TD key={j} className={j === 5 ? WIDE_ONLY : undefined}><Shimmer className={`h-3.5 ${w} max-w-full`} /></TD>
          ))}
        </TR>
      ))}
    </>
  );
}

const ROW_OPENER = '[data-row-open]';
const DECISION_NOUN = ['decision', 'decisions'] as const;

const HISTORY_EMPTY_ICON = (
  <svg className="h-10 w-10" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
    <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
  </svg>
);

export function HistoryTable() {
  useRowNavigation();
  const [chip, setChip] = useState<OutcomeChip>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const lastSelected = useRef<HistoryRun | null>(null);

  // New decisions land on page 1, so only page 1 is polled (HISTORY_REFRESH_MS).
  // Every loaded page is re-read every HISTORY_FULL_REFRESH_MS; Load more fetches
  // only the new page. Page 1's own copy in the loaded pages is kept as well,
  // so a run pushed past it by newer decisions stays until the full refresh.
  const head = useSWR<HistoryResponse>(historyUrl(chip), fetchHistoryPage, { revalidateOnFocus: false, refreshInterval: HISTORY_REFRESH_MS, shouldRetryOnError: false });
  usePollWhileFailing(head.error, () => head.mutate(), HISTORY_REFRESH_MS);
  const { data: pages, error: pagesError, isLoading, size, setSize, mutate: mutatePages } = useSWRInfinite<HistoryResponse>(
    historyKeyFor(chip),
    fetchHistoryPage,
    { revalidateFirstPage: false, revalidateOnFocus: false, revalidateOnReconnect: false, shouldRetryOnError: false },
  );
  usePoll(() => { void mutatePages().catch(() => {}); }, HISTORY_FULL_REFRESH_MS);
  const error = head.error ?? pagesError;
  const mutate = () => Promise.all([head.mutate(), mutatePages()]);
  // Page 1 as just polled first: where a run appears twice, its newest copy wins.
  const merged = useMemo(() => pages && head.data ? [head.data, ...pages] : pages, [pages, head.data]);

  // One stable list per chip: rows keep their place across refreshes.
  const stable = useRef<{ chip: OutcomeChip; list: StableHistory } | null>(null);
  if (stable.current?.chip !== chip) stable.current = { chip, list: new StableHistory(chip !== 'all') };
  const list = stable.current.list;
  const allRuns = useMemo(() => list.merge(merged), [list, merged]);

  const nextCursor = pages?.[pages.length - 1]?.next_cursor ?? null;
  // The last page stopped before it was full: Load more continues the gateway's check.
  const stoppedEarly = pages?.[pages.length - 1]?.scan_stopped_early === true;
  const morePending = pages !== undefined && pages.length > 0 && pages.length < size && nextCursor !== null;
  const loadMoreFailed = pagesError !== undefined && morePending;

  const rootRef = useRef<HTMLDivElement>(null);
  // While the pointer or focus is on the list, new decisions wait above it
  // ("Show N new decisions") instead of pushing rows down.
  const holding = usePointerFocusHold(rootRef);
  const { visible: runs, held, reveal } = useHeldNew(allRuns, r => r.id, holding, chip);
  const focusFirstRow = useRef(false);
  useLayoutEffect(() => {
    if (!focusFirstRow.current) return;
    focusFirstRow.current = false;
    focusEl(rootRef.current?.querySelector<HTMLElement>(ROW_OPENER));
  });
  const loadMore = useLoadMore({
    containerRef: rootRef, itemSelector: ROW_OPENER, count: runs.length,
    pending: morePending, failed: loadMoreFailed, load: () => void setSize(size + 1), noun: DECISION_NOUN,
  });
  /** After a successful Retry: the first row, else the outcome filter (else LoadError falls back to <main>). */
  const afterRetry = () => rootRef.current?.querySelector<HTMLElement>(ROW_OPENER)
    ?? rootRef.current?.querySelector<HTMLElement>('[role="radio"][aria-checked="true"]') ?? null;

  // A changed outcome filter is announced once its first page arrives (not on
  // background refreshes).
  const [announcement, setAnnouncement] = useState('');
  useEffect(() => { if (loadMore.announcement) setAnnouncement(loadMore.announcement); }, [loadMore.announcement]);
  const announcedChip = useRef<OutcomeChip>(chip);
  useEffect(() => {
    if (announcedChip.current === chip || merged === undefined) return;
    announcedChip.current = chip;
    const label = OUTCOME_CHIPS.find(o => o.id === chip)?.label ?? chip;
    const n = runs.length;
    setAnnouncement(`${label}: ${n}${nextCursor ? ' or more' : ''} ${n === 1 && !nextCursor ? 'decision' : 'decisions'} shown.`);
  }, [chip, merged, runs.length, nextCursor]);

  // The open panel follows the row's latest copy; if the row leaves the list
  // (another chip, or it changed state), the last copy stays on screen.
  const liveRun = selectedId ? allRuns.find(r => r.id === selectedId) : undefined;
  if (liveRun) lastSelected.current = liveRun;
  const panelRun = liveRun ?? lastSelected.current;

  function openPanel(run: HistoryRun) {
    lastSelected.current = run;
    setSelectedId(run.id);
    requestAnimationFrame(() => setPanelOpen(true));
  }

  function closePanel() {
    setPanelOpen(false);
    setTimeout(() => setSelectedId(null), 250);
  }

  // For the command palette: what's loaded here, and "open this run" requests.
  useEffect(() => {
    publishLoadedRuns('history', allRuns.map(r => ({
      source: 'history', correlation_id: r.correlation_id, tool_name: r.tool_name,
      actor_id: r.actor_id, target: r.target ?? null, current_state: r.current_state,
    })));
  }, [allRuns]);
  useOpenRequests('history', allRuns, r => r.correlation_id, openPanel);

  const empty = EMPTY_TEXT[chip];

  return (
    <div ref={rootRef} data-hold-root className="space-y-4">
      {/* The slot is fixed-size: where the chips leave no room for it, it always takes its own line,
          flush right (ml-auto) with the table's edge, as on Audit. */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <ChipGroup label="Outcome" options={OUTCOME_CHIPS} value={chip} onChange={setChip} />
        <NewRowsButton className="ml-auto" count={held} noun={DECISION_NOUN} onShow={() => { focusFirstRow.current = true; reveal(); }} />
      </div>

      <UnverifiedBanner counts={merged?.[0]} where="history" />

      {error !== undefined && runs.length > 0 && (
        <LoadError
          compact
          title={loadMoreFailed
            ? 'Couldn’t load more decisions.'
            : 'Couldn’t refresh history. Showing the last loaded decisions.'}
          error={error}
          onRetry={() => { void mutate(); }}
          focusTarget={afterRetry}
        />
      )}

      <Table stack className="md:table-fixed">
        <THead>
          <tr>
            {/* Widths sum to 100% at 768–1279px (Decided at folded into Decided by,
                which is sized so the folded time fits on one line) and from 1280px. */}
            <TH className="w-[17%] px-3 xl:w-[18%]">Tool</TH>
            <TH className="w-[15%] px-3">Agent</TH>
            <TH className="w-[20%] px-3 xl:w-[22%]">Target</TH>
            <TH className="w-[13%] px-3 xl:w-[10%]">Outcome</TH>
            <TH className="w-[25%] px-3 xl:w-[11%]">Decided by</TH>
            <TH className={cn('px-3 xl:w-[16%]', WIDE_ONLY)}>Decided at</TH>
            <TH className="w-[10%] px-3 xl:w-[8%]">Risk</TH>
          </tr>
        </THead>
        <TBody>
          {error !== undefined && runs.length === 0 ? (
            <TR>
              <TD colSpan={COLS}>
                <LoadError title="Couldn’t load history." error={error} onRetry={() => { void mutate(); }} focusTarget={afterRetry} />
              </TD>
            </TR>
          ) : (isLoading || pages === undefined) && runs.length === 0 ? (
            <SkeletonRows />
          ) : runs.length === 0 ? (
            <TR>
              <TD colSpan={COLS}>
                <EmptyState icon={HISTORY_EMPTY_ICON} title={empty.title} description={empty.description} />
              </TD>
            </TR>
          ) : (
            runs.map(run => {
              const at = decisionTime(run);
              return (
                <TR
                  key={run.id}
                  onClick={() => openPanel(run)}
                  data-selected={selectedId === run.id || undefined}
                  className={cn(
                    'cursor-pointer',
                    selectedId === run.id ? 'bg-brand-violet/10' : 'hover:bg-surface-2 focus-within:bg-surface-2',
                  )}
                >
                  <TD className="px-3">
                    {/* Keyboard entry point; a row click still opens the panel too. */}
                    <button
                      type="button"
                      data-row-open={run.id}
                      aria-label={`Open ${safeString(run.tool_name)} decision for ${safeString(run.actor_id)}`}
                      onClick={(e) => { e.stopPropagation(); openPanel(run); }}
                      className={cn(rowOpenButton, 'text-xs text-fg [overflow-wrap:anywhere]')}
                    >
                      <SafeText text={run.tool_name} breakAfter="_" />
                    </button>
                  </TD>
                  <TD label="Agent" className="px-3 font-mono text-xs text-fg-muted [overflow-wrap:anywhere]"><SafeText text={run.actor_id} /></TD>
                  <TD label="Target" className="px-3 font-mono text-xs text-fg">
                    {run.target
                      ? <span data-target className="min-w-0 [overflow-wrap:anywhere] max-md:text-right"><SafeText text={run.target} breakAfter="/" /></span>
                      : <span aria-label="Not available" className="text-fg-muted">—</span>}
                  </TD>
                  <TD label="Outcome" className="px-3">
                    {/* A plain space (not stateLabel's no-break space) so "outcome unknown" can wrap in the narrow 1024px column. */}
                    <Badge tone={stateTone(run.current_state)} className="md:whitespace-normal">{run.current_state.replace(/_/g, ' ')}</Badge>
                    {run.verified === false && <span data-unverified className="mt-1 block"><Badge tone="danger" className="md:whitespace-normal">Can’t be verified</Badge></span>}
                  </TD>
                  <TD label="Decided by" className="px-3 text-xs text-fg-muted">
                    <span data-decided-by className="block font-mono md:truncate" title={run.decided_by ? safeString(run.decided_by, { isolate: true }) : undefined}>
                      {run.decided_by ? <SafeText text={run.decided_by} /> : <span aria-label="No approver" className="text-fg-muted">—</span>}
                    </span>
                    {/* Folded "Decided at" for 768–1279px. */}
                    <span data-decided-at-folded className="hidden whitespace-nowrap tabular-nums text-fg-muted md:max-xl:block">{formatDateTime(at)}</span>
                  </TD>
                  <TD label="Decided at" className={cn('px-3 whitespace-nowrap text-xs tabular-nums text-fg-muted', WIDE_ONLY)}>
                    <time data-decided-at dateTime={at} title={run.decided_at ? at : `Last update ${at}`}>{formatDateTime(at)}</time>
                  </TD>
                  <TD label="Risk" className="px-3">
                    <Badge tone={RISK_TONE[run.risk_tier]}>{RISK_SHORT[run.risk_tier]}</Badge>
                  </TD>
                </TR>
              );
            })
          )}
        </TBody>
      </Table>

      {nextCursor && error === undefined && (
        <div className="flex justify-center">
          <Button ref={loadMore.buttonRef} onClick={loadMore.onLoadMore} busy={loadMore.busy} className="min-w-28" data-load-more>
            {loadMore.busy ? 'Loading…' : stoppedEarly ? 'Check more rows' : 'Load more'}
          </Button>
        </div>
      )}

      {/* Last in the list so the space-y margins don't move anything. */}
      <p role="status" className="sr-only" data-load-more-status>{announcement}</p>

      {panelRun && selectedId && (
        <HistoryDetailPanel
          key={panelRun.correlation_id}
          run={panelRun}
          isOpen={panelOpen}
          onClose={closePanel}
          returnFocus={() => findRowOpener(panelRun.id)}
        />
      )}
    </div>
  );
}
