'use client';

import { useEffect, useRef } from 'react';
import { clearOpenRequest, pendingOpenFor, subscribeOpenRequests, type RunSource } from './loadedRuns';

/**
 * Opens a run's panel when the command palette asks for it. The request waits
 * until the row is in this table's loaded list (the page may still be
 * loading after navigation), then is used once.
 */
export function useOpenRequests<T>(source: RunSource, rows: T[], idOf: (row: T) => string, open: (row: T) => void): void {
  const latest = useRef({ rows, idOf, open });
  useEffect(() => { latest.current = { rows, idOf, open }; });

  useEffect(() => {
    const check = () => {
      const id = pendingOpenFor(source);
      if (!id) return;
      const { rows: list, idOf: getId, open: doOpen } = latest.current;
      const row = list.find(r => getId(r) === id);
      if (!row) return;
      clearOpenRequest();
      doOpen(row);
    };
    check();
    return subscribeOpenRequests(check);
  }, [source, rows]);
}
