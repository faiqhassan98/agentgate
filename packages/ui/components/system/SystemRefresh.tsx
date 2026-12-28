'use client';

import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from 'react';
import useSWR, { useSWRConfig, type Key, type SWRResponse } from 'swr';
import { Button } from '@/components/ui/Button';
import { PageHeader } from '@/components/layout/PageHeader';
import { formatDateTime } from '@/lib/datetime';
import { FetchError } from '@/lib/fetchJson';
import { isGatewayBusy, isGatewayUnreachable } from '@/lib/gatewayErrors';
import { usePollWhileFailing } from '@/lib/usePoll';
import { isSessionEnded } from '@/lib/sessionEnd';

/** Every System health card polls on this one cycle. */
export const SYSTEM_REFRESH_MS = 15_000;
/** At most this many of the page's requests run at once ("Check again", the outage re-check). */
export const SYSTEM_CHECK_CONCURRENCY = 2;
/** After an outage re-check, another can't start for this long (a flapping gateway can't loop). */
export const SYSTEM_RECHECK_COOLDOWN_MS = 10_000;

export const SYSTEM_KEYS = {
  status: ['system-status', '/api/system/status'] as const,
  breakers: ['system-breakers', '/api/circuit-breakers'] as const,
  catalog: '/api/catalog',
  receiptKeys: '/api/receipt-keys',
} as const;
export type CardName = keyof typeof SYSTEM_KEYS;
const CARDS = Object.keys(SYSTEM_KEYS) as CardName[];

/** What a card's last request said about the gateway. 429 is "busy", never an outage. */
export type Outcome = 'ok' | 'unreachable' | 'busy' | 'error' | 'session_ended';
function outcomeOf(error: unknown): Outcome {
  if (error instanceof FetchError && error.sessionEnded) return 'session_ended';
  if (isGatewayUnreachable(error)) return 'unreachable';
  if (isGatewayBusy(error)) return 'busy';
  return 'error';
}

/** Runs tasks with at most `limit` at a time. */
export async function runLimited(tasks: Array<() => Promise<unknown>>, limit: number): Promise<void> {
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const task = tasks[next++]!;
      try { await task(); } catch { /* each card shows its own error */ }
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
}

interface Ctx {
  report: (card: CardName, outcome: Outcome) => void;
}
const SystemRefreshContext = createContext<Ctx | null>(null);

interface HeaderState { checking: boolean; checkedAt: number | null; summary: string }
const HeaderContext = createContext<{ state: HeaderState; checkAll: () => void } | null>(null);

/**
 * What one "Check again" found. A session end wins over everything (once it
 * has ended, polling pauses and the cards don't answer at all); "up to date"
 * only when every card answered and every answer was a success.
 */
export function summaryOf(outcomes: Map<CardName, Outcome>, sessionEnded: boolean): string {
  const all = [...outcomes.values()];
  if (sessionEnded || all.includes('session_ended')) return 'your session has ended, so nothing was checked';
  if (all.includes('unreachable')) return 'the gateway is unreachable';
  if (all.includes('busy')) return 'the gateway was busy, so some cards will try again shortly';
  if (all.includes('error')) return 'some cards couldn’t be refreshed';
  if (CARDS.every(c => outcomes.get(c) === 'ok')) return 'everything is up to date';
  return 'some cards didn’t answer';
}

/**
 * Keeps the System health cards in step:
 * - one "Check again" re-checks every card, at most SYSTEM_CHECK_CONCURRENCY
 *   requests at a time, and says when it finished and what it found;
 * - when one card finds the gateway unreachable (or back), the others re-check
 *   straight away instead of waiting for their next poll. That happens only on
 *   a change, never while a check is running, and at most once per
 *   SYSTEM_RECHECK_COOLDOWN_MS, so a re-check can't set off another.
 * A 429 (gateway busy) is neither an outage nor a recovery.
 */
export function SystemRefreshProvider({ children }: { children: ReactNode }) {
  const { mutate } = useSWRConfig();
  const [state, setState] = useState<HeaderState>({ checking: false, checkedAt: null, summary: '' });
  const running = useRef(false);
  const reach = useRef<'ok' | 'unreachable' | null>(null);
  const lastRecheck = useRef(-Infinity);
  const outcomes = useRef(new Map<CardName, Outcome>());

  const recheck = useCallback((cards: CardName[]) =>
    runLimited(cards.map(c => () => mutate(SYSTEM_KEYS[c] as Key)), SYSTEM_CHECK_CONCURRENCY), [mutate]);

  const report = useCallback((card: CardName, outcome: Outcome) => {
    outcomes.current.set(card, outcome);
    // Only a reachable/unreachable change sets off a re-check; busy, errors and
    // the session ending (not about the gateway) don't.
    if (outcome !== 'ok' && outcome !== 'unreachable') return;
    const before = reach.current;
    reach.current = outcome;
    if (before === null || before === outcome || running.current) return;
    const now = Date.now();
    if (now - lastRecheck.current < SYSTEM_RECHECK_COOLDOWN_MS) return;
    lastRecheck.current = now;
    running.current = true;
    void recheck(CARDS.filter(c => c !== card)).finally(() => { running.current = false; });
  }, [recheck]);

  const checkAll = useCallback(() => {
    if (running.current) return;
    running.current = true;
    outcomes.current.clear();
    setState(s => ({ ...s, checking: true }));
    void recheck(CARDS).finally(() => {
      running.current = false;
      lastRecheck.current = Date.now();
      setState({ checking: false, checkedAt: Date.now(), summary: summaryOf(outcomes.current, isSessionEnded()) });
    });
  }, [recheck]);

  const ctx = useMemo(() => ({ report }), [report]);
  const header = useMemo(() => ({ state, checkAll }), [state, checkAll]);
  return (
    <SystemRefreshContext.Provider value={ctx}>
      <HeaderContext.Provider value={header}>{children}</HeaderContext.Provider>
    </SystemRefreshContext.Provider>
  );
}

/**
 * One System health card's data: polled every SYSTEM_REFRESH_MS, reported to
 * the page so an outage shows on every card at once, with the time of its
 * last successful load.
 */
export function useSystemCard<T>(card: CardName, fetcher: (key: never) => Promise<T>): SWRResponse<T> & { lastOkAt: number | null } {
  const ctx = useContext(SystemRefreshContext);
  const [lastOkAt, setLastOkAt] = useState<number | null>(null);
  const swr = useSWR<T>(SYSTEM_KEYS[card] as Key, fetcher as (key: unknown) => Promise<T>, {
    refreshInterval: SYSTEM_REFRESH_MS,
    revalidateOnFocus: false,
    shouldRetryOnError: false,
    onSuccess: () => { setLastOkAt(Date.now()); ctx?.report(card, 'ok'); },
    onError: (err: unknown) => { ctx?.report(card, outcomeOf(err)); },
  });
  usePollWhileFailing(swr.error, () => swr.mutate(), SYSTEM_REFRESH_MS);
  // A spread would read every SWR getter; keep the response object as it is.
  return Object.assign(swr, { lastOkAt });
}

/** System health's title with the one "Check again" for the whole page. */
export function SystemHeader() {
  const h = useContext(HeaderContext);
  const { checking, checkedAt, summary } = h?.state ?? { checking: false, checkedAt: null, summary: '' };
  const at = checkedAt !== null ? formatDateTime(new Date(checkedAt)) : null;
  return (
    <PageHeader title="System health" description="Gateway probes, tools, circuit breakers and receipt keys. Read-only." times>
      <div className="flex shrink-0 flex-col items-end gap-1 text-right">
        <Button size="sm" onClick={() => h?.checkAll()} loading={checking} data-system-check>
          {checking ? 'Checking…' : 'Check again'}
        </Button>
        <p data-system-checked-at className="text-xs text-fg-muted" aria-hidden={checking || undefined}>
          {checking ? 'Checking every card…' : at ? <>Checked at <time dateTime={new Date(checkedAt!).toISOString()}>{at}</time></> : null}
        </p>
        <p role="status" className="sr-only" data-system-announce>
          {checking ? 'Checking every card…' : at ? `Checked at ${at}: ${summary}.` : ''}
        </p>
      </div>
    </PageHeader>
  );
}
