'use client';

import { useId } from 'react';
import useSWR from 'swr';
import { cn } from '@/lib/cn';
import { formatDateTime } from '@/lib/datetime';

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
  return formatDateTime(iso);
}

function BreakerChip({ b }: { b: CircuitBreaker }) {
  const tipId = useId();
  return (
    <div className="group relative max-w-full">
      {/* Focusable so the details are reachable by keyboard, not only on hover. */}
      <span
        tabIndex={0}
        aria-describedby={tipId}
        className={cn(
          'inline-flex max-w-full items-center gap-1.5 rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset cursor-default',
          'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus',
          b.tripped ? 'bg-danger/10 text-danger ring-danger/25' : 'bg-success/10 text-success ring-success/25',
        )}
      >
        <span aria-hidden="true" className={cn('h-1.5 w-1.5 shrink-0 rounded-full', b.tripped ? 'bg-danger' : 'bg-success')} />
        <span className="min-w-0 truncate font-mono">{b.tool_name}</span>
        <span className="shrink-0">· {b.tripped ? 'tripped' : 'ok'}</span>
      </span>
      <div
        id={tipId}
        role="tooltip"
        className="absolute left-0 top-full z-50 mt-1 hidden w-56 rounded-md border border-line-strong bg-surface p-3 text-xs text-fg-muted shadow-panel group-hover:block group-focus-within:block"
      >
        <div className="mb-2 font-medium text-fg">{b.tool_name}</div>
        <div className="space-y-1">
          <div>Errors: <span className="font-mono">{b.error_count}</span></div>
          <div>Tripped: <span className="font-mono">{b.tripped ? 'yes' : 'no'}</span></div>
          {b.tripped_at && <div>Tripped at: <span className="font-mono">{formatDate(b.tripped_at)}</span></div>}
          {b.reset_at && <div>Reset at: <span className="font-mono">{formatDate(b.reset_at)}</span></div>}
        </div>
      </div>
    </div>
  );
}

interface Props {
  /** sidebar: stacked list; rail: tripped count only; bar: horizontal strip (narrow screens). */
  variant: 'sidebar' | 'rail' | 'bar';
}

export function SystemStatusStrip({ variant }: Props) {
  const { data } = useSWR<CircuitBreakersResponse>('/api/circuit-breakers', fetcher, {
    refreshInterval: 30000,
  });

  const breakers = data?.circuit_breakers ?? [];
  if (breakers.length === 0) return null;

  if (variant === 'rail') {
    const tripped = breakers.filter(b => b.tripped).length;
    const label = tripped > 0
      ? `${tripped} circuit breaker${tripped === 1 ? '' : 's'} tripped`
      : 'All circuit breakers ok';
    return (
      <div
        title={label}
        className={cn(
          'mx-auto flex flex-col items-center rounded px-1 py-1 text-[10px] font-semibold leading-tight ring-1 ring-inset',
          tripped > 0 ? 'bg-danger/10 text-danger ring-danger/25' : 'bg-success/10 text-success ring-success/25',
        )}
      >
        <span aria-hidden="true">{tripped > 0 ? tripped : 'ok'}</span>
        <span aria-hidden="true">{tripped > 0 ? 'tripped' : 'cb'}</span>
        <span className="sr-only">{label}</span>
      </div>
    );
  }

  if (variant === 'bar') {
    return (
      <div className="border-b border-line bg-surface px-4 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="mr-1 text-xs font-medium text-fg-muted">Circuit breakers:</span>
          {breakers.map(b => <BreakerChip key={b.tool_name} b={b} />)}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="mb-2 px-2 text-[11px] font-medium uppercase tracking-[0.08em] text-fg-subtle">Circuit breakers</div>
      <div className="flex flex-col items-start gap-1.5 rounded-lg border border-line bg-surface p-2.5">
        {breakers.map(b => <BreakerChip key={b.tool_name} b={b} />)}
      </div>
    </div>
  );
}
