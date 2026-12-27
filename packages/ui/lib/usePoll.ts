'use client';

import { useEffect, useRef } from 'react';
import { isSessionEnded } from './sessionEnd';

/**
 * Calls `fn` every `ms`, like SWR's refreshInterval: skipped while the tab is
 * hidden or after the session has ended, and once straight away when a hidden
 * tab becomes visible again. For refreshes that pick which pages to re-fetch,
 * which SWR's own interval can't do.
 */
export function usePoll(fn: () => void, ms: number): void {
  const fnRef = useRef(fn);
  useEffect(() => { fnRef.current = fn; });
  useEffect(() => {
    const run = () => {
      if (document.visibilityState === 'hidden' || isSessionEnded()) return;
      fnRef.current();
    };
    const t = setInterval(run, ms);
    const onVisible = () => { if (document.visibilityState === 'visible') run(); };
    document.addEventListener('visibilitychange', onVisible);
    return () => { clearInterval(t); document.removeEventListener('visibilitychange', onVisible); };
  }, [ms]);
}

/**
 * SWR skips its refreshInterval while a key is in error, leaving recovery to
 * its exponential error retry (minutes apart after a long outage). Polled
 * data uses `shouldRetryOnError: false` plus this instead: while the last
 * request failed (unreachable, busy, anything), try again once per `ms`, the
 * same cadence as the poll itself, so recovery shows promptly and a busy
 * gateway is asked again later, never in a burst.
 */
export function usePollWhileFailing(error: unknown, retry: () => Promise<unknown>, ms: number): void {
  const failing = useRef(false);
  useEffect(() => { failing.current = error !== undefined; });
  usePoll(() => { if (failing.current) void retry().catch(() => {}); }, ms);
}
