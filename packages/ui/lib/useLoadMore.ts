'use client';

import { useLayoutEffect, useRef, useState, type RefObject } from 'react';
import { focusEl, focusIsLost, retryButtonIn } from './focus';

interface Options {
  /** Wraps the table, its error boxes and the Load more button. */
  containerRef: RefObject<HTMLElement | null>;
  /** One focusable element per row (the row's opener or expand button). */
  itemSelector: string;
  /** Rows currently shown. */
  count: number;
  /** What the announcement calls "shown", if not `count` (the Queue leaves out runs held in place after they left). */
  shownCount?: number;
  /** A requested page hasn't arrived yet. */
  pending: boolean;
  /** The last request failed (an error box with Retry is showing). */
  failed: boolean;
  /** Ask for the next page. */
  load: () => void;
  /** Singular and plural, e.g. ['run', 'runs']. */
  noun: readonly [string, string];
}

/**
 * "Load more" that keeps keyboard focus (WCAG 2.4.3) and says what happened
 * (WCAG 4.1.3).
 *  - Repeat presses while a page is loading are ignored by a synchronous guard.
 *  - When the rows arrive, focus moves to the first new row, if focus was still
 *    on the button, lost, or on the error's Retry. Otherwise it is left alone.
 *  - If the request fails the button goes away, so focus moves to Retry.
 *  - `announcement` is for an always-present polite live region.
 */
export function useLoadMore({ containerRef, itemSelector, count, shownCount, pending, failed, load, noun }: Options) {
  const guard = useRef(false);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  /** Set by a press: the last row's element and the count before it. */
  const armed = useRef<{ last: Element | null; before: number } | null>(null);
  const [announcement, setAnnouncement] = useState('');

  function onLoadMore() {
    if (guard.current || pending) return;
    guard.current = true;
    const items = containerRef.current?.querySelectorAll(itemSelector);
    armed.current = { last: items && items.length > 0 ? items[items.length - 1]! : null, before: count };
    load();
  }

  useLayoutEffect(() => {
    const a = armed.current;
    if (!a) return;
    const root = containerRef.current;
    if (failed) {
      // The button is gone; Retry is the way on. Stay armed: if the retry
      // brings the page, its first row still gets focus.
      guard.current = false;
      if (focusIsLost()) focusEl(retryButtonIn(root));
      return;
    }
    if (pending) return;
    armed.current = null;
    guard.current = false;

    const items = root ? [...root.querySelectorAll<HTMLElement>(itemSelector)] : [];
    const at = a.last ? items.indexOf(a.last as HTMLElement) : -1;
    const firstNew = at >= 0 ? items[at + 1] : items[a.before];
    const added = Math.max(0, count - a.before);
    const active = document.activeElement;
    const focusWasOurs = focusIsLost() || active === buttonRef.current
      || (root !== null && active !== null && root.querySelector('[data-error-kind]')?.contains(active) === true);
    if (added > 0 && firstNew && focusWasOurs) focusEl(firstNew);
    else if (focusIsLost()) focusEl(buttonRef.current ?? root);
    const [one, many] = noun;
    const shown = shownCount ?? count;
    setAnnouncement(added > 0
      ? `${added} more ${added === 1 ? one : many} loaded, ${shown} shown.`
      : `No more ${many} loaded, ${shown} shown.`);
  }, [pending, failed, count, shownCount, containerRef, itemSelector, noun]);

  return { onLoadMore, buttonRef, announcement, busy: pending && !failed };
}
