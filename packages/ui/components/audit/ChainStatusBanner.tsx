'use client';

import { useEffect, useState, type ReactNode } from 'react';
import useSWR from 'swr';
import { fetchJson, FetchError } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { isGatewayUnreachable } from '@/lib/gatewayErrors';
import { Button } from '@/components/ui/Button';
import { CopyButton } from '@/components/ui/CopyButton';
import { Shimmer } from '@/components/ui/Shimmer';
import { cn } from '@/lib/cn';

interface ChainStatus {
  head_seq_no: number;
  head_event_hash: string;
  head_event_type: string | null;
  head_created_at: string | null;
  head_matches_events_table: boolean;
  checked_at: string;
  note: string;
}

/** A check result plus when this browser received it. */
interface Checked { status: ChainStatus; receivedAt: number }

export const CHAIN_REFRESH_MS = 30_000;
/**
 * A passed check counts for this long after it arrived (browser clock). After
 * that, with no newer answer, the banner stops being green and checks again.
 */
export const CHAIN_FRESH_MS = 60_000;

export type ChainState = 'checking' | 'passed' | 'failed' | 'unavailable';

const fetchChain = async (url: string): Promise<Checked> =>
  ({ status: await fetchJson<ChainStatus>(url), receivedAt: Date.now() });

const ICON: Record<ChainState, ReactNode> = {
  checking: (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9" strokeOpacity="0.3" /><path d="M21 12a9 9 0 0 0-9-9" />
    </svg>
  ),
  passed: (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3 4.5 6v5.5c0 4.5 3.2 8.2 7.5 9.5 4.3-1.3 7.5-5 7.5-9.5V6L12 3Z" /><path d="m8.5 12 2.5 2.5 4.5-5" />
    </svg>
  ),
  failed: (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 2.5 1.5 21h21L12 2.5Z" /><path d="M12 9.5v5M12 17.5h.01" />
    </svg>
  ),
  unavailable: (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9" /><path d="M12 7.5v5M12 16h.01" />
    </svg>
  ),
};

const TONE: Record<ChainState, string> = {
  checking: 'border-line bg-surface text-fg-muted',
  passed: 'border-success/40 bg-success/10 text-success',
  failed: 'border-danger/60 bg-danger/10 text-danger',
  unavailable: 'border-warning/40 bg-warning/10 text-warning',
};

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle">{label}</dt>
      <dd className="mt-0.5 text-sm text-fg">{children}</dd>
    </div>
  );
}

function HeadFacts({ status }: { status: ChainStatus }) {
  return (
    <dl className="mt-4 grid gap-4 sm:grid-cols-[auto_auto_1fr] sm:gap-8">
      <Fact label="Head seq">
        <span data-head-seq className="font-mono">#{status.head_seq_no}</span>
        {status.head_event_type && <span className="text-fg-muted"> ({status.head_event_type})</span>}
      </Fact>
      <Fact label="Checked at">
        <time dateTime={status.checked_at} className="tabular-nums">{formatDateTime(status.checked_at)}</time>
      </Fact>
      <Fact label="Head hash">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <code data-head-hash className="min-w-0 break-all font-mono text-xs">{status.head_event_hash}</code>
          <CopyButton text={status.head_event_hash} label="Copy head hash" />
        </span>
      </Fact>
    </dl>
  );
}

/**
 * The Audit log's hero: the gateway's head check (not a full chain walk).
 * Four states. Green only for a passed check received within CHAIN_FRESH_MS
 * and with no error since; never green by default or from stale data.
 */
export function ChainStatusBanner() {
  const { data, error, mutate } = useSWR<Checked>('/api/audit/chain-status', fetchChain, {
    refreshInterval: CHAIN_REFRESH_MS,
  });

  // Re-render when a passed check goes stale even if no new answer arrives,
  // and when a background tab becomes visible (its timers may not have run).
  const [, setTick] = useState(0);
  useEffect(() => {
    if (!data) return;
    const left = data.receivedAt + CHAIN_FRESH_MS - Date.now();
    if (left <= 0) return;
    const t = setTimeout(() => setTick(n => n + 1), left + 1);
    return () => clearTimeout(t);
  }, [data]);
  useEffect(() => {
    const onVisible = () => { if (document.visibilityState === 'visible') setTick(n => n + 1); };
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, []);

  const stale = data !== undefined && Date.now() - data.receivedAt > CHAIN_FRESH_MS;
  // Stale with no error: say "Checking" and ask again (once per stale answer).
  useEffect(() => {
    if (stale && !error) void mutate();
  }, [stale, error, mutate]);

  const headMissing = error instanceof FetchError && error.status === 503 && error.code === 'CHAIN_HEAD_MISSING';
  const matches = data?.status.head_matches_events_table;

  const state: ChainState =
    headMissing || matches === false ? 'failed'
    : error ? 'unavailable'
    : data === undefined ? 'checking'
    : typeof matches !== 'boolean' ? 'unavailable'
    : stale ? 'checking'
    : 'passed';

  let title: string;
  let body: ReactNode;
  switch (state) {
    case 'failed':
      title = headMissing
        ? 'Chain integrity check FAILED: chain head is missing.'
        : `Chain integrity check FAILED at seq #${data!.status.head_seq_no}.`;
      body = (
        <p>
          {headMissing
            ? 'The gateway has no chain head row. That is a tamper signal, not an outage.'
            : 'The chain head does not match the newest event in the log. That is a tamper signal.'}{' '}
          Run <code className="font-mono">verify-chain</code> now.
        </p>
      );
      break;
    case 'unavailable':
      title = 'Chain status unavailable';
      body = error && isGatewayUnreachable(error)
        ? <p>Can&apos;t reach the Pactra gateway, so the chain head can&apos;t be checked. Nothing here counts as a pass.</p>
        : (
          <p>
            The head check didn&apos;t answer properly, so nothing here counts as a pass.
            {error instanceof FetchError && <span className="ml-1 font-mono text-xs text-fg-muted">{error.code ?? `HTTP ${error.status}`}</span>}
          </p>
        );
      break;
    case 'checking':
      title = 'Checking the chain head…';
      body = <p>Asking the gateway whether the chain head matches the newest event.</p>;
      break;
    case 'passed':
      title = `Head check passed at seq #${data!.status.head_seq_no}`;
      body = (
        <p>
          The chain head matches the newest event in the log. This is a head check only, not a walk of the whole
          chain: run <code className="font-mono">verify-chain</code> for the full integrity check.
        </p>
      );
      break;
  }

  return (
    <section
      aria-label="Audit chain status"
      data-chain-state={state}
      data-chain-status={state === 'passed' ? 'ok' : state}
      className={cn('rounded-xl border p-5 sm:p-6', TONE[state])}
    >
      <div role={state === 'failed' ? 'alert' : 'status'} className="flex flex-wrap items-start gap-4">
        <span className={cn('shrink-0', state === 'checking' && 'motion-safe:animate-spin')}>{ICON[state]}</span>
        <div className="min-w-0 flex-1 basis-56">
          <h2 data-chain-title className="font-display text-base font-semibold sm:text-lg">{title}</h2>
          <div className="mt-1 text-sm text-fg">{body}</div>
        </div>
        {state !== 'checking' && (
          <Button size="sm" className="shrink-0" onClick={() => void mutate()}>
            {state === 'unavailable' ? 'Retry' : 'Check again'}
          </Button>
        )}
      </div>
      {data && state !== 'unavailable' ? (
        <HeadFacts status={data.status} />
      ) : state === 'checking' ? (
        <div className="mt-4 grid gap-4 sm:grid-cols-3" aria-hidden="true">
          <Shimmer className="h-8" /><Shimmer className="h-8" /><Shimmer className="h-8" />
        </div>
      ) : null}
    </section>
  );
}
