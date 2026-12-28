'use client';

import { useLayoutEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import useSWR from 'swr';
import useSWRInfinite from 'swr/infinite';
import { auditSeverity, type AuditSeverity } from '@/lib/auditSeverity';
import { formatDateTime } from '@/lib/datetime';
import { fetchJsonShared } from '@/lib/fetchJson';
import { cn } from '@/lib/cn';
import { useLoadMore } from '@/lib/useLoadMore';
import { usePoll, usePollWhileFailing } from '@/lib/usePoll';
import { useHeldNew, usePointerFocusHold } from '@/lib/useHold';
import { focusEl } from '@/lib/focus';
import { NewRowsButton } from '@/components/ui/NewRowsButton';
import { LoadError } from '@/components/ui/LoadError';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { CopyButton } from '@/components/ui/CopyButton';
import { EmptyState } from '@/components/ui/EmptyState';
import { Shimmer } from '@/components/ui/Shimmer';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/Table';
import { JsonText, SafeText } from '@/components/ui/SafeText';

export interface AuditEvent {
  seq_no: number;
  action_run_id: string;
  event_type: string;
  actor_id: string;
  tool_name: string;
  payload_redacted: unknown;
  metadata: unknown;
  created_at: string;
  event_hash?: string;
  prev_event_hash?: string;
}

interface AuditResponse {
  events: AuditEvent[];
  next_cursor: string | null;
}

export interface AuditFilterValues {
  tool_name?: string;
  actor_id?: string;
  event_type?: string;
  correlation_id?: string;
}

/** Page 1, where new events land. */
export const AUDIT_REFRESH_MS = 30_000;
/** Every loaded page. Events never change once written, so this only re-checks paging. */
export const AUDIT_FULL_REFRESH_MS = 60_000;

function buildUrl(filters: AuditFilterValues, cursor?: string): string {
  const params = new URLSearchParams();
  if (filters.tool_name) params.set('tool_name', filters.tool_name);
  if (filters.actor_id) params.set('actor_id', filters.actor_id);
  if (filters.event_type) params.set('event_type', filters.event_type);
  if (filters.correlation_id) params.set('correlation_id', filters.correlation_id);
  // Newest first. A refresh re-requests page 1, which is where new events land;
  // later pages are keyed by the cursor of the page before, so if page 1 moves
  // they are re-fetched from the new cursor (no gaps, no duplicates).
  params.set('order', 'desc');
  if (cursor) params.set('cursor', cursor);
  return `/api/audit?${params.toString()}`;
}

const SEVERITY_CLASSES: Record<AuditSeverity, string> = {
  danger:  'text-danger font-semibold',
  warning: 'text-warning font-semibold',
  success: 'text-success',
  neutral: 'text-fg-muted',
};

function AuditHead() {
  return (
    <THead>
      <tr>
        <TH className="w-24 py-2 font-mono">Seq</TH>
        <TH className="py-2">Event</TH>
        <TH className="py-2">Tool</TH>
        <TH className="py-2">Actor</TH>
        <TH className="py-2">Time</TH>
      </tr>
    </THead>
  );
}

function Json({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <p className="text-xs italic text-fg-muted">None recorded.</p>;
  return (
    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-canvas p-3 font-mono text-xs text-fg">
      <JsonText value={value} />
    </pre>
  );
}

function HashLine({ label, hash, copyLabel }: { label: string; hash: string | undefined; copyLabel: string }) {
  return (
    <div>
      <h4 className="mb-1 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle">{label}</h4>
      {hash ? (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <code className="min-w-0 break-all font-mono text-xs text-fg">{hash}</code>
          <CopyButton text={hash} label={copyLabel} />
        </div>
      ) : <p className="text-xs italic text-fg-muted">Not returned.</p>}
    </div>
  );
}

function EventDetail({ ev }: { ev: AuditEvent }) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div>
        <h4 className="mb-1 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle">Metadata</h4>
        <Json value={ev.metadata} />
      </div>
      <div>
        <h4 className="mb-1 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle">
          Payload <span className="font-normal normal-case tracking-normal">(redacted)</span>
        </h4>
        <Json value={ev.payload_redacted} />
      </div>
      <HashLine label="Event hash" hash={ev.event_hash} copyLabel={`Copy event hash for event ${ev.seq_no}`} />
      <HashLine label="Previous hash" hash={ev.prev_event_hash} copyLabel={`Copy previous hash for event ${ev.seq_no}`} />
    </div>
  );
}

function SkeletonRows() {
  return (
    <>
      {[...Array(8)].map((_, i) => (
        <TR key={i} aria-hidden="true" data-skeleton-row>
          {['w-10', 'w-24', 'w-32', 'w-24', 'w-28'].map((w, j) => (
            <TD key={j} className="py-2"><Shimmer className={`h-3.5 ${w} max-w-full`} /></TD>
          ))}
        </TR>
      ))}
    </>
  );
}

const EVENT_TOGGLE = 'tr[data-seq] button[aria-expanded]';
const EVENT_NOUN = ['event', 'events'] as const;

/**
 * Where the "Show N new events" slot goes when the page puts it beside the
 * filters (AuditFilters): `host` is the fixed-size spot in the filter row and
 * `holdRef` the element that holds new rows while the pointer or focus is on
 * it (filters and table together). Without it the slot sits above the table
 * and the table itself is the hold area.
 */
export type AuditSlotPlacement = { host: HTMLElement | null; holdRef: RefObject<HTMLElement | null> };

export function AuditTable({ filters, slotPlacement }: { filters: AuditFilterValues; slotPlacement?: AuditSlotPlacement }) {
  // Page keys are built from the filters, so a filter change gives a new first
  // key and useSWRInfinite starts again at page 1; no cursor state to reset.
  const getKey = (index: number, prev: AuditResponse | null): string | null => {
    if (index === 0) return buildUrl(filters);
    if (!prev?.next_cursor) return null;
    return buildUrl(filters, prev.next_cursor);
  };

  // New events land on page 1, so only page 1 is polled; every loaded page is
  // re-read every AUDIT_FULL_REFRESH_MS, and Load more fetches only the new page.
  const head = useSWR<AuditResponse>(buildUrl(filters), fetchJsonShared<AuditResponse>, { refreshInterval: AUDIT_REFRESH_MS, shouldRetryOnError: false });
  usePollWhileFailing(head.error, () => head.mutate(), AUDIT_REFRESH_MS);
  const { data: pages, error: pagesError, isLoading, size, setSize, mutate: mutatePages } = useSWRInfinite<AuditResponse>(
    getKey,
    fetchJsonShared<AuditResponse>,
    { revalidateFirstPage: false, revalidateOnFocus: false, revalidateOnReconnect: false, shouldRetryOnError: false },
  );
  usePoll(() => { void mutatePages().catch(() => {}); }, AUDIT_FULL_REFRESH_MS);
  const error = head.error ?? pagesError;
  const mutate = () => Promise.all([head.mutate(), mutatePages()]);

  // Open rows by seq_no: seq numbers never change, so rows stay open across
  // refreshes and Load more.
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set());
  function toggle(seq: number) {
    setExpanded(prev => {
      const next = new Set(prev);
      if (next.has(seq)) next.delete(seq); else next.add(seq);
      return next;
    });
  }

  // Polled page 1 plus the loaded pages, each event once, newest first.
  const allEvents = useMemo(() => {
    const bySeq = new Map<number, AuditEvent>();
    for (const p of [head.data, ...(pages ?? [])]) for (const ev of p?.events ?? []) if (!bySeq.has(ev.seq_no)) bySeq.set(ev.seq_no, ev);
    return [...bySeq.values()].sort((a, b) => b.seq_no - a.seq_no);
  }, [head.data, pages]);
  const nextCursor = pages?.[pages.length - 1]?.next_cursor ?? null;
  // A page was asked for (Load more) but isn't there: still loading, or it failed.
  const morePending = size > 0 && pages !== undefined && pages[size - 1] === undefined;

  const rootRef = useRef<HTMLDivElement>(null);
  // While the pointer or focus is on the log, new events wait above it
  // ("Show N new events") instead of pushing rows down.
  const holding = usePointerFocusHold(slotPlacement?.holdRef ?? rootRef);
  const { visible: events, held, reveal } = useHeldNew(allEvents, ev => ev.seq_no, holding, getKey(0, null));
  const focusFirstRow = useRef(false);
  useLayoutEffect(() => {
    if (!focusFirstRow.current) return;
    focusFirstRow.current = false;
    focusEl(rootRef.current?.querySelector<HTMLElement>(EVENT_TOGGLE));
  });
  const loadMore = useLoadMore({
    containerRef: rootRef, itemSelector: EVENT_TOGGLE, count: events.length,
    pending: morePending, failed: pagesError !== undefined && morePending, load: () => void setSize(size + 1), noun: EVENT_NOUN,
  });
  /** After a successful Retry: the first event's toggle (else LoadError falls back to <main>). */
  const afterRetry = () => rootRef.current?.querySelector<HTMLElement>(EVENT_TOGGLE) ?? null;

  const showNew = <NewRowsButton count={held} noun={EVENT_NOUN} onShow={() => { focusFirstRow.current = true; reveal(); }} />;

  // One container for every state, so the pointer/focus hold is attached from the start.
  if (slotPlacement) {
    return (
      <div ref={rootRef} className="space-y-4">
        {body()}
        {slotPlacement.host && createPortal(showNew, slotPlacement.host)}
      </div>
    );
  }
  return <div ref={rootRef} data-hold-root className="space-y-4">{body()}</div>;

  function body() {
  if (error && allEvents.length === 0) {
    return <LoadError title="Couldn’t load the audit log." error={error} onRetry={() => void mutate()} focusTarget={afterRetry} />;
  }

  // Standalone, the "Show N new" slot is in every state that shows the table
  // or the empty card, so the table doesn't move up and back down while a
  // filter loads. Beside the filters it is always there (see slotPlacement).
  const slot = slotPlacement ? null : <div className="flex justify-end">{showNew}</div>;

  if ((isLoading || pages === undefined) && allEvents.length === 0) {
    return (
      <>
        {slot}
        <Table stack aria-busy="true" aria-label="Loading audit log">
          <AuditHead />
          <TBody><SkeletonRows /></TBody>
        </Table>
      </>
    );
  }

  if (allEvents.length === 0) {
    return (
      <>
      {slot}
      <Card>
        <EmptyState
          {...(filters.correlation_id
            ? { title: 'No audit events', description: 'This run has no events in the log, or it was removed by retention.' }
            : filters.tool_name || filters.actor_id || filters.event_type
            ? { title: 'No events match these filters', description: 'Clear a filter to see more.' }
            : { title: 'No audit events', description: 'The audit log has no events.' })}
        />
      </Card>
      </>
    );
  }

  return (
    <>
      {slot}
      {error && (
        <LoadError compact title="Couldn’t refresh the audit log. Showing the last loaded events." error={error} onRetry={() => void mutate()} focusTarget={afterRetry} />
      )}
      <Table stack>
        <AuditHead />
        <TBody>
          {events.flatMap(ev => {
            const sev = auditSeverity(ev.event_type);
            const open = expanded.has(ev.seq_no);
            const detailId = `audit-event-${ev.seq_no}`;
            const rows = [
              <TR key={ev.seq_no} data-seq={ev.seq_no} className={cn('hover:bg-surface-2', open && 'bg-surface-2')}>
                <TD className="py-2 font-mono text-xs text-fg-subtle">
                  <button
                    type="button"
                    aria-expanded={open}
                    aria-controls={detailId}
                    aria-label={`Event ${ev.seq_no} details`}
                    onClick={() => toggle(ev.seq_no)}
                    className="inline-flex items-center gap-1.5 rounded px-1 py-0.5 text-fg-muted hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
                  >
                    <svg width="10" height="10" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
                      className={cn('motion-safe:transition-transform motion-safe:duration-150', open && 'rotate-90')}>
                      <path d="m7 4 6 6-6 6" />
                    </svg>
                    {ev.seq_no}
                  </button>
                </TD>
                <TD label="Event" className={cn('py-2 font-mono text-xs', SEVERITY_CLASSES[sev])}><SafeText text={ev.event_type} /></TD>
                <TD label="Tool" className="py-2 font-mono text-xs text-fg break-all"><SafeText text={ev.tool_name} /></TD>
                <TD label="Actor" className="py-2 font-mono text-xs text-fg-muted break-all"><SafeText text={ev.actor_id} /></TD>
                <TD label="Time" className="py-2 whitespace-nowrap text-xs tabular-nums text-fg-muted">
                  <time dateTime={ev.created_at}>{formatDateTime(ev.created_at)}</time>
                </TD>
              </TR>,
            ];
            if (open) {
              rows.push(
                <TR key={`${ev.seq_no}-detail`} id={detailId} data-detail-for={ev.seq_no}
                  className="bg-surface-2/60 max-md:-mt-3 max-md:rounded-t-none max-md:border-t-0">
                  <TD colSpan={5} className="py-4">
                    <EventDetail ev={ev} />
                  </TD>
                </TR>,
              );
            }
            return rows;
          })}
        </TBody>
      </Table>
      {nextCursor && !error && (
        <div className="flex justify-center">
          <Button ref={loadMore.buttonRef} onClick={loadMore.onLoadMore} busy={loadMore.busy} className="min-w-28" data-load-more>
            {loadMore.busy ? 'Loading…' : 'Load more'}
          </Button>
        </div>
      )}
      {/* Last so the space-y margins don't move anything. */}
      <p role="status" className="sr-only" data-load-more-status>{loadMore.announcement}</p>
    </>
  );
  }
}
