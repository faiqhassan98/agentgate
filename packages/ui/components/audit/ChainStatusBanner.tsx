'use client';

import type { ReactNode } from 'react';
import useSWR from 'swr';
import { fetchJson, FetchError } from '@/lib/fetchJson';
import { LoadError } from '@/components/ui/LoadError';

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
    <div role="alert" className="w-full rounded-md bg-red-700 px-4 py-3 text-sm text-white font-bold">
      ⚠ {children} Run verify-chain CLI immediately.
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

  if (isLoading || !data) return null;

  if (data.head_matches_events_table === false) {
    return <FailedBanner>Chain integrity check FAILED at seq #{data.head_seq_no}.</FailedBanner>;
  }

  if (data.head_matches_events_table === true) {
    return (
      <div className="w-full rounded-md bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 px-4 py-3 text-sm text-zinc-700 dark:text-zinc-300">
        <p>
          Chain integrity: OK — head seq #{data.head_seq_no}
          {data.head_event_type && ` (${data.head_event_type})`}
        </p>
        {data.note && (
          <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">{data.note}</p>
        )}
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
