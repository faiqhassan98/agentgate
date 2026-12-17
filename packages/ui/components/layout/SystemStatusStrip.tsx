'use client';

import useSWR from 'swr';

interface CircuitBreaker {
  tool_name: string;
  error_count: number;
  last_error_at: string | null;
  tripped: boolean;
  tripped_at: string | null;
  reset_at: string | null;
}

interface CircuitBreakersResponse {
  circuit_breakers: CircuitBreaker[];
}

const fetcher = (url: string) => fetch(url).then(r => r.json()) as Promise<CircuitBreakersResponse>;

function formatDate(iso: string | null): string {
  if (!iso) return '—';
  return new Date(iso).toLocaleString();
}

export function SystemStatusStrip() {
  const { data } = useSWR<CircuitBreakersResponse>('/api/circuit-breakers', fetcher, {
    refreshInterval: 30000,
  });

  const breakers = data?.circuit_breakers ?? [];
  if (breakers.length === 0) return null;

  return (
    <div className="border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 px-4 py-2">
      <div className="max-w-6xl mx-auto flex flex-wrap gap-2 items-center">
        <span className="text-xs font-medium text-zinc-500 dark:text-zinc-400 mr-1">
          Circuit breakers:
        </span>
        {breakers.map(b => (
          <div key={b.tool_name} className="relative group">
            <span
              className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium cursor-default ${
                b.tripped
                  ? 'bg-red-100 dark:bg-red-900/40 text-[#991b1b] dark:text-[#f87171]'
                  : 'bg-green-100 dark:bg-green-900/40 text-[#166534] dark:text-[#4ade80]'
              }`}
            >
              {b.tool_name}
            </span>
            <div className="absolute left-0 top-full mt-1 z-50 hidden group-hover:block w-56 rounded-md border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 shadow-md dark:shadow-none p-3 text-xs text-zinc-700 dark:text-zinc-300">
              <div className="font-medium text-zinc-900 dark:text-zinc-50 mb-2">{b.tool_name}</div>
              <div className="space-y-1">
                <div>Errors: <span className="font-mono">{b.error_count}</span></div>
                <div>Tripped: <span className="font-mono">{b.tripped ? 'yes' : 'no'}</span></div>
                {b.tripped_at && <div>Tripped at: <span className="font-mono">{formatDate(b.tripped_at)}</span></div>}
                {b.reset_at && <div>Reset at: <span className="font-mono">{formatDate(b.reset_at)}</span></div>}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
