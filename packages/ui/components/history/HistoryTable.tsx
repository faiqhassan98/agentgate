'use client';

import useSWR from 'swr';
import { useState } from 'react';
import { HistoryDetailPanel } from './HistoryDetailPanel';
import { LoadError } from '@/components/ui/LoadError';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { Table, TBody, TD, TH, THead } from '@/components/ui/Table';
import { fetchJson } from '@/lib/fetchJson';
import { cn } from '@/lib/cn';
import { RISK_SHORT, RISK_TONE, findRowOpener, rowOpenButton, stateLabel, stateTone } from '@/lib/runDisplay';

const TERMINAL_STATES = [
  'approved', 'rejected', 'blocked', 'expired', 'failed', 'executed', 'outcome_unknown',
].join(',');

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
}

interface RunsResponse {
  runs: HistoryRun[];
  next_cursor: string | null;
}

const fetcher = (url: string) => fetchJson<RunsResponse>(url);

function formatAbsDate(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

function SkeletonRows() {
  return (
    <>
      {[...Array(4)].map((_, i) => (
        <tr key={i}>
          {[...Array(6)].map((_, j) => (
            <td key={j} className="px-4 py-3">
              <Skeleton className={`h-4 ${j === 0 ? 'w-32' : j === 1 ? 'w-24' : j === 4 ? 'w-28' : 'w-16'}`} />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

const HISTORY_EMPTY_ICON = (
  <svg className="h-10 w-10" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
    <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
  </svg>
);

export function HistoryTable() {
  const [selectedRun, setSelectedRun] = useState<HistoryRun | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const [cursors, setCursors] = useState<string[]>([]);

  const lastCursor = cursors[cursors.length - 1];
  const url = lastCursor
    ? `/api/runs?state=${TERMINAL_STATES}&sort=updated_at_desc&limit=25&cursor=${encodeURIComponent(lastCursor)}`
    : `/api/runs?state=${TERMINAL_STATES}&sort=updated_at_desc&limit=25`;

  const { data, error, isLoading, mutate } = useSWR<RunsResponse>(url, fetcher, {
    revalidateOnFocus: false,
  });

  const runs = data?.runs ?? [];
  const nextCursor = data?.next_cursor ?? null;

  function openPanel(run: HistoryRun) {
    setSelectedRun(run);
    requestAnimationFrame(() => setPanelOpen(true));
  }

  function closePanel() {
    setPanelOpen(false);
    setTimeout(() => setSelectedRun(null), 250);
  }

  return (
    <div>
      {error !== undefined && runs.length > 0 && (
        <LoadError
          compact
          title="Could not refresh history. Showing the last loaded results."
          error={error}
          onRetry={() => { void mutate(); }}
        />
      )}

      <Table>
        <THead>
          <tr>
            <TH>Tool</TH>
            <TH>Actor</TH>
            <TH>Outcome</TH>
            <TH>Decided by</TH>
            <TH>Decided at</TH>
            <TH>Risk</TH>
          </tr>
        </THead>
        <TBody>
          {error !== undefined && runs.length === 0 ? (
            <tr>
              <td colSpan={6}>
                <LoadError
                  title="Could not load history."
                  error={error}
                  onRetry={() => { void mutate(); }}
                />
              </td>
            </tr>
          ) : isLoading && runs.length === 0 ? (
            <SkeletonRows />
          ) : runs.length === 0 ? (
            <tr>
              <td colSpan={6}>
                <EmptyState icon={HISTORY_EMPTY_ICON} title="No decisions yet" description="Approved, rejected, and expired actions will appear here" />
              </td>
            </tr>
          ) : (
            runs.map(run => (
              <tr
                key={run.id}
                onClick={() => openPanel(run)}
                data-selected={selectedRun?.id === run.id || undefined}
                className={cn(
                  'cursor-pointer motion-safe:transition-colors motion-safe:duration-150',
                  selectedRun?.id === run.id ? 'bg-brand-violet/10' : 'hover:bg-surface-2',
                )}
              >
                <TD className="max-w-[12rem] truncate">
                  {/* Keyboard entry point; a row click still opens the panel too. */}
                  <button
                    type="button"
                    data-row-open={run.id}
                    aria-label={`Open ${run.tool_name} decision for ${run.actor_id}`}
                    onClick={(e) => { e.stopPropagation(); openPanel(run); }}
                    className={cn(rowOpenButton, 'max-w-full truncate text-xs text-fg')}
                  >
                    {run.tool_name}
                  </button>
                </TD>
                <TD className="max-w-[10rem] truncate text-fg-muted">{run.actor_id}</TD>
                <TD><Badge tone={stateTone(run.current_state)}>{stateLabel(run.current_state)}</Badge></TD>
                <TD className="max-w-[10rem] truncate text-fg-muted">
                  {run.approved_by ?? <span className="text-fg-subtle">—</span>}
                </TD>
                <TD className="whitespace-nowrap tabular-nums text-fg-muted">
                  <span title={run.updated_at}>{formatAbsDate(run.updated_at)}</span>
                </TD>
                <TD><Badge tone={RISK_TONE[run.risk_tier]}>{RISK_SHORT[run.risk_tier]}</Badge></TD>
              </tr>
            ))
          )}
        </TBody>
      </Table>

      {nextCursor && (
        <div className="mt-4 flex justify-center">
          <Button onClick={() => setCursors(prev => [...prev, nextCursor])}>Load more</Button>
        </div>
      )}

      {selectedRun && (
        <HistoryDetailPanel
          run={selectedRun}
          isOpen={panelOpen}
          onClose={closePanel}
          returnFocus={() => findRowOpener(selectedRun.id)}
        />
      )}
    </div>
  );
}
