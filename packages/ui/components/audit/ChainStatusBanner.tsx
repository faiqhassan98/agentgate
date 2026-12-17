'use client';

import useSWR from 'swr';

interface ChainStatus {
  head_seq_no: number;
  head_event_hash: string;
  head_event_type: string | null;
  head_created_at: string | null;
  head_matches_events_table: boolean;
  checked_at: string;
  note: string;
}

const fetcher = (url: string) => fetch(url).then(r => r.json()) as Promise<ChainStatus>;

export function ChainStatusBanner() {
  const { data, isLoading } = useSWR<ChainStatus>(
    '/api/audit/chain-status',
    fetcher,
    { refreshInterval: 30000 },
  );

  if (isLoading || !data) return null;

  if (data.head_matches_events_table) {
    return (
      <div className="w-full rounded-md bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 px-4 py-3 text-sm text-zinc-700 dark:text-zinc-300">
        Chain integrity: OK — head seq #{data.head_seq_no}
        {data.head_event_type && ` (${data.head_event_type})`}
      </div>
    );
  }

  return (
    <div className="w-full rounded-md bg-red-700 px-4 py-3 text-sm text-white font-bold">
      ⚠ Chain integrity check FAILED at seq #{data.head_seq_no}. Run verify-chain CLI immediately.
    </div>
  );
}
