'use client';

import useSWR from 'swr';
import { useState, useRef } from 'react';
import { RunRow } from './RunRow';
import { ActionDetailPanel } from './ActionDetailPanel';
import { LoadError } from '@/components/ui/LoadError';
import { assertOk, fetchJson } from '@/lib/fetchJson';

interface CatalogTool {
  name: string;
  resourceAllowlist?: string[];
}

interface CatalogResponse {
  tools: CatalogTool[];
}

function useBlockedTools(): { blockedTools: string[]; catalogError: unknown; retryCatalog: () => void } {
  const { data, error, mutate } = useSWR<CatalogResponse>('/api/catalog', (url: string) =>
    fetchJson<CatalogResponse>(url),
    { revalidateOnFocus: false },
  );
  const blockedTools = data
    ? data.tools
      .filter(t => 'resourceAllowlist' in t && (t.resourceAllowlist ?? []).length === 0)
      .map(t => t.name)
    : [];
  return { blockedTools, catalogError: error, retryCatalog: () => { void mutate(); } };
}

interface Run {
  id: string;
  correlation_id: string;
  tool_name: string;
  actor_id: string;
  current_state: string;
  risk_tier: 1 | 2 | 3;
  ttl_expires_at: string | null;
  created_at: string;
  quorum_threshold?: number;
  votes_so_far?: number;
}

interface RunsResponse {
  runs: Run[];
  next_cursor: string | null;
}

type FetchResult = { data: RunsResponse; fetchStart: number; clientReceiveTime: number };

function buildFetcher(serverDateRef: React.MutableRefObject<string | null>) {
  return async (url: string): Promise<FetchResult> => {
    const fetchStart = Date.now();
    const res = await assertOk(await fetch(url));
    const clientReceiveTime = Date.now();
    serverDateRef.current = res.headers.get('date');
    const data = await res.json() as RunsResponse;
    return { data, fetchStart, clientReceiveTime };
  };
}

function SkeletonRows() {
  return (
    <>
      {[...Array(3)].map((_, i) => (
        <tr key={i} className="border-l-4 border-l-transparent">
          {[...Array(6)].map((_, j) => (
            <td key={j} className="px-4 py-3">
              <div className={`animate-pulse rounded bg-zinc-100 dark:bg-zinc-800 h-4 ${j === 0 ? 'w-32' : j === 1 ? 'w-24' : j === 4 ? 'w-28' : 'w-12'}`} />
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
        <path strokeLinecap="round" strokeLinejoin="round" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
      </svg>
      <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">Queue is clear</p>
      <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-500">No actions are pending approval right now</p>
    </div>
  );
}

export function RunsTable() {
  const { blockedTools, catalogError, retryCatalog } = useBlockedTools();
  const [selectedRun, setSelectedRun] = useState<Run | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const [cursors, setCursors] = useState<string[]>([]);
  const serverDateRef = useRef<string | null>(null);
  const fetchStartRef = useRef<number>(0);
  const clientReceiveRef = useRef<number>(0);
  const fetcher = buildFetcher(serverDateRef);

  const lastCursor = cursors[cursors.length - 1];
  const url = lastCursor
    ? `/api/runs?state=pending_approval&limit=25&cursor=${encodeURIComponent(lastCursor)}`
    : '/api/runs?state=pending_approval&limit=25';

  const { data: swrData, error: runsError, isLoading, mutate: retryRuns } = useSWR<FetchResult>(
    url,
    fetcher,
    {
      refreshInterval: 5000,
      onSuccess: (d) => {
        fetchStartRef.current = d.fetchStart;
        clientReceiveRef.current = d.clientReceiveTime;
      },
    },
  );

  const runs = swrData?.data.runs ?? [];
  const nextCursor = swrData?.data.next_cursor ?? null;

  function openPanel(run: Run) {
    setSelectedRun(run);
    requestAnimationFrame(() => setPanelOpen(true));
  }

  function closePanel() {
    setPanelOpen(false);
    setTimeout(() => setSelectedRun(null), 250);
  }

  return (
    <div>
      {catalogError !== undefined && (
        <LoadError
          compact
          title="Could not load the tool catalog."
          error={catalogError}
          onRetry={retryCatalog}
        />
      )}

      {runsError !== undefined && runs.length > 0 && (
        <LoadError
          compact
          title="Could not refresh the queue. Showing the last loaded results."
          error={runsError}
          onRetry={() => { void retryRuns(); }}
        />
      )}

      {blockedTools.length > 0 && (
        <div className="mb-4 rounded-md border-l-4 border-warning dark:border-warning-dark bg-amber-50 dark:bg-amber-950/40 px-4 py-3 text-sm text-warning dark:text-warning-dark">
          The following tools have no allowlisted resources and will block every write/destructive
          action:{' '}
          <span className="font-mono font-medium">{blockedTools.join(', ')}</span>.{' '}
          Add entries to <code className="font-mono">config/tools.json</code> to allow specific resources.
        </div>
      )}

      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 shadow-card dark:shadow-none overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-zinc-50 dark:bg-zinc-900 border-b border-zinc-200 dark:border-zinc-800">
            <tr>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Tool</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Actor</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Risk</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">TTL</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Created</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Votes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
            {runsError !== undefined && runs.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  <LoadError
                    title="Could not load the approval queue."
                    error={runsError}
                    onRetry={() => { void retryRuns(); }}
                  />
                </td>
              </tr>
            ) : isLoading && runs.length === 0 ? (
              <SkeletonRows />
            ) : runs.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  <EmptyState />
                </td>
              </tr>
            ) : (
              runs.map(run => (
                <RunRow
                  key={run.id}
                  run={run}
                  serverDate={serverDateRef.current}
                  fetchStart={fetchStartRef.current}
                  clientReceiveTime={clientReceiveRef.current}
                  isSelected={selectedRun?.correlation_id === run.correlation_id}
                  onClick={() => openPanel(run)}
                />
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
        <ActionDetailPanel
          key={selectedRun.correlation_id}
          run={selectedRun}
          isOpen={panelOpen}
          onClose={closePanel}
        />
      )}
    </div>
  );
}
