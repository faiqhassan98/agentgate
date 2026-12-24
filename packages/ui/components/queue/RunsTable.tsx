'use client';

import useSWR from 'swr';
import { useState, useRef } from 'react';
import { RunRow } from './RunRow';
import { ActionDetailPanel } from './ActionDetailPanel';
import { LoadError } from '@/components/ui/LoadError';
import { Button } from '@/components/ui/Button';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { Table, TBody, TH, THead } from '@/components/ui/Table';
import { assertOk, fetchJson } from '@/lib/fetchJson';
import { findRowOpener } from '@/lib/runDisplay';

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
              <Skeleton className={`h-4 ${j === 0 ? 'w-32' : j === 1 ? 'w-24' : j === 4 ? 'w-28' : 'w-12'}`} />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

const QUEUE_EMPTY_ICON = (
  <svg className="h-10 w-10" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
    <path strokeLinecap="round" strokeLinejoin="round" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
  </svg>
);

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
        <div className="mb-4 rounded-lg border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-warning">
          The following tools have no allowlisted resources and will block every write/destructive
          action:{' '}
          <span className="font-mono font-medium">{blockedTools.join(', ')}</span>.{' '}
          Add entries to <code className="font-mono">config/tools.json</code> to allow specific resources.
        </div>
      )}

      <Table>
        <THead>
          <tr>
            <TH>Tool</TH>
            <TH>Actor</TH>
            <TH>Risk</TH>
            <TH>TTL</TH>
            <TH>Created</TH>
            <TH>Votes</TH>
          </tr>
        </THead>
        <TBody>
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
                <EmptyState icon={QUEUE_EMPTY_ICON} title="Queue is clear" description="No actions are pending approval right now" />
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
        </TBody>
      </Table>

      {nextCursor && (
        <div className="mt-4 flex justify-center">
          <Button onClick={() => setCursors(prev => [...prev, nextCursor])}>Load more</Button>
        </div>
      )}

      {selectedRun && (
        <ActionDetailPanel
          key={selectedRun.correlation_id}
          run={selectedRun}
          isOpen={panelOpen}
          onClose={closePanel}
          returnFocus={() => findRowOpener(selectedRun.correlation_id)}
        />
      )}
    </div>
  );
}
