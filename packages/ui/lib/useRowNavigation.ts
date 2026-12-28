'use client';

import { useEffect } from 'react';
import { singleKeyAllowed } from './keyboard';
import { markKeyboardModality } from './inputModality';

/**
 * j / k move focus through the table's row openers ([data-row-open]); Enter
 * opens the focused row (the openers are buttons). Selection is focus on a
 * row's own button, so a live refresh that adds or removes other rows doesn't
 * move it. There is deliberately no key that approves or rejects.
 */
export function useRowNavigation(enabled = true): void {
  useEffect(() => {
    if (!enabled) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key !== 'j' && e.key !== 'k') return;
      if (e.shiftKey || !singleKeyAllowed(e)) return;
      const rows = Array.from(document.querySelectorAll<HTMLElement>('[data-row-open]'));
      if (rows.length === 0) return;
      const at = rows.findIndex(r => r === document.activeElement);
      const next = at === -1 ? 0 : Math.min(rows.length - 1, Math.max(0, at + (e.key === 'j' ? 1 : -1)));
      e.preventDefault();
      const row = rows[next]!;
      const before = document.activeElement;
      row.focus();
      // Focus moved by keyboard: show the row's focus ring even after a mouse click
      // (pointer mode). Not at the ends, where focus stays where it was.
      if (document.activeElement === row && before !== row) markKeyboardModality();
      row.scrollIntoView?.({ block: 'nearest' });
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [enabled]);
}
