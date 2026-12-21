'use client';

import useSWR from 'swr';
import { useState, useRef } from 'react';
import { RunRow } from './RunRow';
import { ActionDetailPanel } from './ActionDetailPanel';

interface CatalogTool {
  name: string;
  resourceAllowlist?: string[];
}

interface CatalogResponse {
  tools: CatalogTool[];
}

function useBlockedTools(): string[] {
  const { data } = useSWR<CatalogResponse>('/api/catalog', (url: string) =>
    fetch(url).then(r => r.json() as Promise<CatalogResponse>),
    { revalidateOnFocus: false },
  );
  if (!data) return [];
  return data.tools
    .filter(t => 'resourceAllowlist' in t && (t.resourceAllowlist ?? []).length === 0)
    .map(t => t.name);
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
    const res = await fetch(url);
    const clientReceiveTime = Date.now();
    serverDateRef.current = res.headers.get('date');
    const data = await res.json() as RunsResponse;
    return { data, fetchStart, clientReceiveTime };
  };
}

export function RunsTable() {
  const blockedTools = useBlockedTools();
  const [selectedRun, setSelectedRun] = useState<Run | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const serverDateRef = useRef<string | null>(null);
  const fetchStartRef = useRef<number>(0);
  const clientReceiveRef = useRef<number>(0);
  const fetcher = buildFetcher(serverDateRef);

  const lastCursor = cursors[cursors.length - 1];
  const url = lastCursor
    ? `/api/runs?state=pending_approval&limit=25&cursor=${encodeURIComponent(lastCursor)}`
    : '/api/runs?state=pending_approval&limit=25';

  const { data: swrData, isLoading } = useSWR<FetchResult>(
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

  if (isLoading && runs.length === 0) {
    return (
      <div className="text-sm text-zinc-500 dark:text-zinc-400 py-8 text-center">
        Loading…
      </div>
    );
  }

  if (!isLoading && runs.length === 0) {
    return (
      <div className="text-sm text-zinc-500 dark:text-zinc-400 py-8 text-center">
        No pending approvals.
      </div>
    );
  }

  return (
    <div>
      {blockedTools.length > 0 && (
        <div className="mb-4 rounded-md border border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 text-sm text-[#92400e] dark:text-[#fbbf24]">
          The following tools have no allowlisted resources and will block every write/destructive
          action:{' '}
          <span className="font-mono font-medium">{blockedTools.join(', ')}</span>.{' '}
          Add entries to <code className="font-mono">config/tools.json</code> to allow specific resources.
        </div>
      )}
      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 overflow-hidden">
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
            {runs.map(run => (
              <RunRow
                key={run.id}
                run={run}
                serverDate={serverDateRef.current}
                fetchStart={fetchStartRef.current}
                clientReceiveTime={clientReceiveRef.current}
                isSelected={selectedRun?.correlation_id === run.correlation_id}
                onClick={() => setSelectedRun(run)}
              />
            ))}
          </tbody>
        </table>
      </div>

      {nextCursor && (
        <div className="mt-4 flex justify-center">
          <button
            onClick={() => setCursors(prev => [...prev, nextCursor])}
            className="rounded-md border border-zinc-300 dark:border-zinc-700 px-4 py-2 text-sm text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 motion-safe:transition-colors motion-safe:duration-150"
          >
            Load more
          </button>
        </div>
      )}

      {selectedRun && (
        <ActionDetailPanel
          run={selectedRun}
          onClose={() => setSelectedRun(null)}
        />
      )}
    </div>
  );
}
