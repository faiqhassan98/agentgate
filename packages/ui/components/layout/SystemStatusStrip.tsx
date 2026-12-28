'use client';

import { useId } from 'react';
import useSWR from 'swr';
import { usePollWhileFailing } from '@/lib/usePoll';
import { cn } from '@/lib/cn';
import { formatDateTime } from '@/lib/datetime';
import { BADGE_TONE } from '@/components/ui/Badge';
import { SafeText } from '@/components/ui/SafeText';
import { FetchError, fetchJson } from '@/lib/fetchJson';
import { isGatewayBusy, isGatewayUnreachable } from '@/lib/gatewayErrors';
import { breakerSummary, breakerVerdict, type CircuitBreaker } from '@/lib/system';

interface CircuitBreakersResponse {
  circuit_breakers: CircuitBreaker[];
}

// fetchJson throws on a non-2xx answer, so SWR keeps the last good data and
// reports the error, instead of treating an error body as "no breakers".
const fetcher = (url: string) => fetchJson<CircuitBreakersResponse>(url);

function StaleNote({ text, className }: { text: string; className?: string }) {
  return <p data-breaker-stale="" className={cn('text-xs text-fg-muted', className)}>{text}</p>;
}

function formatDate(iso: string | null): string {
  if (!iso) return '—';
  return formatDateTime(iso);
}

function BreakerChip({ b }: { b: CircuitBreaker }) {
  const tipId = useId();
  // Same wording as the System page: no row or no errors is "No errors recorded", never "ok".
  const v = breakerVerdict(b);
  const tone = BADGE_TONE[v.tone];
  return (
    <div className="group relative max-w-full">
      {/* Focusable so the details are reachable by keyboard, not only on hover. */}
      <span
        tabIndex={0}
        aria-describedby={tipId}
        className={cn(
          'inline-flex max-w-full flex-wrap items-center gap-x-1.5 gap-y-0.5 rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset cursor-default',
          'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus',
          tone.chip,
        )}
        data-breaker-chip={b.tool_name}
      >
        {/* Wraps rather than truncating, so similar tool names stay distinguishable. */}
        <span className="inline-flex min-w-0 items-center gap-1.5">
          <span aria-hidden="true" className={cn('h-1.5 w-1.5 shrink-0 rounded-full', tone.dot)} />
          <span className="min-w-0 font-mono [overflow-wrap:anywhere]"><SafeText text={b.tool_name} breakAfter="_" /></span>
        </span>
        <span className="whitespace-nowrap">· {v.label}</span>
      </span>
      <div
        id={tipId}
        role="tooltip"
        className="absolute left-0 top-full z-50 mt-1 hidden w-56 rounded-md border border-line-strong bg-surface p-3 text-xs text-fg-muted shadow-panel group-hover:block group-focus-within:block"
      >
        <div className="mb-2 font-medium text-fg"><SafeText text={b.tool_name} /></div>
        <div className="space-y-1">
          <div className="text-fg">{v.detail}</div>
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

/** Circuit breakers are re-read this often (and as often while a read is failing). */
export const STRIP_REFRESH_MS = 30_000;

export function SystemStatusStrip({ variant }: Props) {
  const { data, error, mutate } = useSWR<CircuitBreakersResponse>('/api/circuit-breakers', fetcher, {
    refreshInterval: STRIP_REFRESH_MS,
    shouldRetryOnError: false,
  });
  usePollWhileFailing(error, () => mutate(), STRIP_REFRESH_MS);

  const breakers = data?.circuit_breakers ?? [];
  // A failed request keeps the last chips (SWR keeps data) and says so.
  // Says why, so it reads as the same outage the page shows, not a second problem.
  const why = error === undefined ? ''
    : error instanceof FetchError && error.sessionEnded ? ': your session has ended'
    : isGatewayUnreachable(error) ? ': the gateway isn’t answering'
    : isGatewayBusy(error) ? ': the gateway is busy'
    : '';
  const stale = error === undefined ? null
    : data ? `Couldn’t refresh circuit-breaker status${why}.`
    : `Couldn’t load circuit-breaker status${why}.`;
  if (breakers.length === 0 && stale === null) return null;

  if (variant === 'rail') {
    const sum = breakerSummary(breakers);
    const label = stale ? `${sum.label}. ${stale}` : sum.label;
    return (
      <div
        title={label}
        data-breaker-rail={sum.tone}
        data-breaker-stale={stale ? '' : undefined}
        className={cn(
          'mx-auto flex flex-col items-center rounded px-1 py-1 text-[10px] font-semibold leading-tight ring-1 ring-inset',
          BADGE_TONE[sum.tone].chip,
        )}
      >
        <span aria-hidden="true">{sum.short[0]}</span>
        <span aria-hidden="true">{sum.short[1]}</span>
        {/* Out of date: a question mark, not colour alone. */}
        {stale && <span aria-hidden="true">?</span>}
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
          {stale && <StaleNote text={stale} />}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="mb-2 px-2 text-[11px] font-medium uppercase tracking-[0.08em] text-fg-subtle">Circuit breakers</div>
      <div className="flex flex-col items-start gap-1.5 rounded-lg border border-line bg-surface p-2.5">
        {breakers.map(b => <BreakerChip key={b.tool_name} b={b} />)}
        {stale && <StaleNote text={stale} />}
      </div>
    </div>
  );
}
