'use client';

import type { ReactNode } from 'react';
import useSWR from 'swr';
import { fetchJson, FetchError } from '@/lib/fetchJson';
import { LoadError } from '@/components/ui/LoadError';
import { Skeleton } from '@/components/ui/Skeleton';

interface ChainStatus {
  head_seq_no: number;
  head_event_hash: string;
  head_event_type: string | null;
  head_created_at: string | null;
  head_matches_events_table: boolean;
  checked_at: string;
  note: string;
}

function FailedBanner({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="flex w-full items-start gap-2.5 rounded-lg border border-danger/50 bg-danger/10 px-4 py-3 text-sm font-semibold text-danger">
      <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="mt-0.5 shrink-0">
        <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
      </svg>
      <p>{children} Run verify-chain CLI immediately.</p>
    </div>
  );
}

export function ChainStatusBanner() {
  const { data, error, isLoading, mutate } = useSWR<ChainStatus>(
    '/api/audit/chain-status',
    fetchJson<ChainStatus>,
    { refreshInterval: 30000 },
  );

  // The gateway answers 503 CHAIN_HEAD_MISSING when the head row is gone:
  // that is a tamper signal, not an outage.
  if (error instanceof FetchError && error.status === 503 && error.code === 'CHAIN_HEAD_MISSING') {
    return <FailedBanner>Chain integrity check FAILED: chain head is missing.</FailedBanner>;
  }

  if (error) {
    return (
      <LoadError
        compact
        title="Chain status unavailable"
        error={error}
        onRetry={() => void mutate()}
      />
    );
  }

  if (isLoading || !data) return <Skeleton className="h-12 w-full rounded-lg" />;

  if (data.head_matches_events_table === false) {
    return <FailedBanner>Chain integrity check FAILED at seq #{data.head_seq_no}.</FailedBanner>;
  }

  if (data.head_matches_events_table === true) {
    return (
      <div data-chain-status="ok" className="flex w-full items-start gap-2.5 rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-fg">
        <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="mt-0.5 shrink-0 text-success">
          <path d="M4 10.5 8 14.5 16 5.5" />
        </svg>
        <div>
        <p>
          Chain integrity: OK — head seq #{data.head_seq_no}
          {data.head_event_type && ` (${data.head_event_type})`}
        </p>
        {data.note && (
          <p className="mt-1 text-xs text-fg-muted">{data.note}</p>
        )}
        </div>
      </div>
    );
  }

  // An ok response without a boolean is not something we can vouch for either way.
  return (
    <LoadError
      compact
      title="Chain status unavailable"
      error={new Error('unexpected response from gateway')}
      onRetry={() => void mutate()}
    />
  );
}
