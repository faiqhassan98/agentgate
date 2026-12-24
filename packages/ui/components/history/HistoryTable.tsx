'use client';

import useSWR from 'swr';
import { useState } from 'react';
import { HistoryDetailPanel } from './HistoryDetailPanel';
import { LoadError } from '@/components/ui/LoadError';
import { fetchJson } from '@/lib/fetchJson';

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

// Outcome badge — reuses verified design-system color tokens from risk-tier badges.
const OUTCOME_BADGE: Record<string, string> = {
  approved:        'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  executed:        'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  rejected:        'text-zinc-600 dark:text-zinc-400 bg-zinc-100 dark:bg-zinc-800 ring-zinc-200 dark:ring-zinc-700',
  outcome_unknown: 'text-zinc-600 dark:text-zinc-400 bg-zinc-100 dark:bg-zinc-800 ring-zinc-200 dark:ring-zinc-700',
  expired:         'text-[#92400e] dark:text-[#fbbf24] bg-[#92400e]/[0.08] dark:bg-[#fbbf24]/[0.08] ring-[#92400e]/20 dark:ring-[#fbbf24]/20',
  blocked:         'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
  failed:          'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
};

const RISK_TIER_BADGE: Record<1 | 2 | 3, string> = {
  1: 'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  2: 'text-[#92400e] dark:text-[#fbbf24] bg-[#92400e]/[0.08] dark:bg-[#fbbf24]/[0.08] ring-[#92400e]/20 dark:ring-[#fbbf24]/20',
  3: 'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
};

const RISK_TIER_LABEL: Record<1 | 2 | 3, string> = { 1: 'Low', 2: 'Med', 3: 'High' };

function formatAbsDate(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

function OutcomeBadge({ state }: { state: string }) {
  const cls = OUTCOME_BADGE[state] ?? OUTCOME_BADGE['outcome_unknown']!;
  const label = state.replace(/_/g, '\u00a0');
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ${cls}`}>
      {label}
    </span>
  );
}

function SkeletonRows() {
  return (
    <>
      {[...Array(4)].map((_, i) => (
        <tr key={i}>
          {[...Array(6)].map((_, j) => (
            <td key={j} className="px-4 py-3">
              <div className={`animate-pulse rounded bg-zinc-100 dark:bg-zinc-800 h-4 ${j === 0 ? 'w-32' : j === 1 ? 'w-24' : j === 4 ? 'w-28' : 'w-16'}`} />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

function EmptyState() {
  return (
    <div className="flex flex-col items-center justify-center py-16 px-4">
      <svg
        className="w-10 h-10 text-zinc-300 dark:text-zinc-700 mb-4"
        fill="none"
        viewBox="0 0 24 24"
        stroke="currentColor"
        strokeWidth={1.5}
        aria-hidden="true"
      >
        <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
      </svg>
      <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">No decisions yet</p>
      <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-500">Approved, rejected, and expired actions will appear here</p>
    </div>
  );
}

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

      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 shadow-card dark:shadow-none overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-zinc-50 dark:bg-zinc-900 border-b border-zinc-200 dark:border-zinc-800">
            <tr>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Tool</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Actor</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Outcome</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Decided by</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Decided at</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Risk</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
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
                <td colSpan={6}><EmptyState /></td>
              </tr>
            ) : (
              runs.map(run => (
                <tr
                  key={run.id}
                  onClick={() => openPanel(run)}
                  className={[
                    'cursor-pointer motion-safe:transition-colors motion-safe:duration-150',
                    selectedRun?.id === run.id
                      ? 'bg-brand-50 dark:bg-brand-800/20'
                      : 'hover:bg-zinc-50/80 dark:hover:bg-zinc-800/50',
                  ].join(' ')}
                >
                  <td className="px-4 py-3 font-mono text-xs text-zinc-800 dark:text-zinc-200 max-w-[12rem] truncate">
                    {run.tool_name}
                  </td>
                  <td className="px-4 py-3 text-zinc-600 dark:text-zinc-400 max-w-[10rem] truncate">
                    {run.actor_id}
                  </td>
                  <td className="px-4 py-3">
                    <OutcomeBadge state={run.current_state} />
                  </td>
                  <td className="px-4 py-3 text-zinc-600 dark:text-zinc-400 max-w-[10rem] truncate">
                    {run.approved_by ?? <span className="text-zinc-400 dark:text-zinc-600">—</span>}
                  </td>
                  <td className="px-4 py-3 tabular-nums text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                    <span title={run.updated_at}>{formatAbsDate(run.updated_at)}</span>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ${RISK_TIER_BADGE[run.risk_tier]}`}>
                      {RISK_TIER_LABEL[run.risk_tier]}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {nextCursor && (
        <div className="mt-4 flex justify-center">
          <button
            onClick={() => setCursors(prev => [...prev, nextCursor])}
            className="rounded-md border border-zinc-300 dark:border-zinc-700 px-4 py-2 text-sm text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 motion-safe:transition-colors motion-safe:duration-150"
          >
            Load more
          </button>
        </div>
      )}

      {selectedRun && (
        <HistoryDetailPanel
          run={selectedRun}
          isOpen={panelOpen}
          onClose={closePanel}
        />
      )}
    </div>
  );
}
