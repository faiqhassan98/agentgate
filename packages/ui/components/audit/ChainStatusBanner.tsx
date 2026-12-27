'use client';

import { useEffect, useRef, useState, type ReactNode } from 'react';
import useSWR from 'swr';
import { usePollWhileFailing } from '@/lib/usePoll';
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
  /** Highest seq_no in audit_events (0 when empty). */
  newest_seq_no?: number;
  /** The first of the gateway's three checks that failed; null when all passed. */
  failed_check?: FailedCheck | null;
  checked_at: string;
  note: string;
}

/**
 * What GET /audit/chain-status checks (one snapshot, no chain walk):
 *  head_event_exists  the head points at an event row that exists (or seq 0 with no events);
 *  head_hash_matches  that event's hash equals the head's hash;
 *  head_is_newest     no event has a higher seq_no than the head.
 */
type FailedCheck = 'head_event_exists' | 'head_hash_matches' | 'head_is_newest';

/** Why the head check failed, in words, from the check that failed. */
function failureText(s: ChainStatus): string {
  const head = `#${s.head_seq_no}`;
  switch (s.failed_check) {
    case 'head_event_exists':
      return `The chain head points at event ${head}, but no event with that number exists.`;
    case 'head_hash_matches':
      return `The chain head’s hash doesn’t match the hash stored on event ${head}.`;
    case 'head_is_newest':
      return s.head_seq_no === 0
        ? `The chain head is still at the start (#0), but events up to #${s.newest_seq_no ?? '?'} exist.`
        : `Events up to #${s.newest_seq_no ?? '?'} exist, but the chain head stops at ${head}.`;
    default:
      return 'The chain head doesn’t match the events table.';
  }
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
      <dt className="text-[11px] font-medium uppercase tracking-[0.06em] text-fg-muted">{label}</dt>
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
    shouldRetryOnError: false,
  });
  usePollWhileFailing(error, () => mutate(), CHAIN_REFRESH_MS);

  // "Check again" / "Retry": one check at a time (synchronous guard). The
  // button stays mounted and focused, says "Checking…", and the result on
  // screen is marked as the previous one until the answer arrives.
  const guard = useRef(false);
  const [manual, setManual] = useState(false);
  const [manualDoneAt, setManualDoneAt] = useState<number | null>(null);
  async function checkNow() {
    if (guard.current) return;
    guard.current = true;
    setManual(true);
    try {
      await mutate();
    } catch {
      // The error is in `error` already; the banner shows it.
    } finally {
      guard.current = false;
      setManual(false);
      setManualDoneAt(Date.now());
    }
  }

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
        ? 'Chain head check FAILED: chain head is missing.'
        : `Chain head check FAILED at seq #${data!.status.head_seq_no}.`;
      body = (
        <p>
          {headMissing
            ? 'The gateway has no chain head row. That is a tamper signal, not an outage.'
            : <><span data-chain-failure>{failureText(data!.status)}</span> That is a tamper signal.</>}{' '}
          Run <code className="font-mono">verify-chain</code> now.
        </p>
      );
      break;
    case 'unavailable':
      title = 'Chain status unavailable';
      body = error instanceof FetchError && error.sessionEnded
        ? <p>Your session has ended, so the chain head can&apos;t be checked. Nothing here counts as a pass. Sign in again to check it.</p>
        : error instanceof FetchError && error.status === 429
        ? <p>The gateway is busy, so the head check didn&apos;t run. Nothing here counts as a pass. It will try again shortly.</p>
        : error && isGatewayUnreachable(error)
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
      body = <p>Asking the gateway whether the chain head is the newest event and its hash matches.</p>;
      break;
    case 'passed':
      title = `Head check passed at seq #${data!.status.head_seq_no}`;
      body = (
        <p>
          The chain head is the newest event in the log, and its hash matches the hash stored on that event. This is
          a head check only, not a walk of the whole chain: run <code className="font-mono">verify-chain</code> for
          the full integrity check.
        </p>
      );
      break;
  }

  const showButton = state !== 'checking' || manual;

  return (
    <section
      aria-label="Audit chain status"
      data-chain-state={state}
      data-chain-status={state === 'passed' ? 'ok' : state}
      className={cn('rounded-xl border p-5 sm:p-6', TONE[state])}
    >
      <div className="flex flex-wrap items-start gap-4">
        {/* The text's live region. Normally one persistent role="status" (read
            whole on change). A failure mounts a new role="alert" in its place
            (a fresh alert with its text is read at once, unlike a role changed
            on an existing element). The button stays outside, so it keeps focus. */}
        <div
          key={state === 'failed' ? 'alert' : 'status'}
          role={state === 'failed' ? 'alert' : 'status'}
          aria-atomic="true"
          data-chain-live
          className="flex min-w-0 flex-1 basis-64 items-start gap-4"
        >
          <span className={cn('shrink-0', state === 'checking' && 'motion-safe:animate-spin')}>{ICON[state]}</span>
          <div className="min-w-0 flex-1">
            <h2 data-chain-title className="font-display text-base font-semibold sm:text-lg">{title}</h2>
            <div className="mt-1 text-sm text-fg">{body}</div>
            {manual && state !== 'checking' ? (
              <p data-chain-rechecking className="mt-2 text-xs text-fg-muted">
                Checking again… What&apos;s shown is from the previous check.
              </p>
            ) : manualDoneAt !== null && state !== 'checking' ? (
              <p data-chain-checked-at className="mt-2 text-xs text-fg-muted">
                Checked again at <time dateTime={new Date(manualDoneAt).toISOString()}>{formatDateTime(new Date(manualDoneAt))}</time>.
              </p>
            ) : null}
          </div>
        </div>
        {showButton && (
          <Button size="sm" className="shrink-0" onClick={() => void checkNow()} loading={manual} data-chain-check>
            {manual ? 'Checking…' : state === 'unavailable' ? 'Retry' : 'Check again'}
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
