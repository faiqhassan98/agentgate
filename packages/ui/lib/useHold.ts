'use client';

import { useEffect, useRef, useState, type RefObject } from 'react';

/**
 * True while the pointer is over `ref`'s element or keyboard focus is inside
 * it. Tables use it to keep rows where they are (no row moves under the
 * pointer just before a click, and a focused row is never removed); the
 * changes are applied once both have left.
 */
export function usePointerFocusHold(ref: RefObject<HTMLElement | null>): boolean {
  const [pointer, setPointer] = useState(false);
  const [focus, setFocus] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const enter = () => setPointer(true);
    const leave = () => setPointer(false);
    const focusIn = () => setFocus(true);
    const focusOut = (e: FocusEvent) => {
      if (!(e.relatedTarget instanceof Node && el.contains(e.relatedTarget))) setFocus(false);
    };
    el.addEventListener('pointerenter', enter);
    el.addEventListener('pointerleave', leave);
    el.addEventListener('focusin', focusIn);
    el.addEventListener('focusout', focusOut);
    setFocus(el.contains(document.activeElement));
    return () => {
      el.removeEventListener('pointerenter', enter);
      el.removeEventListener('pointerleave', leave);
      el.removeEventListener('focusin', focusIn);
      el.removeEventListener('focusout', focusOut);
    };
  }, [ref]);
  // A focused element that was removed fires no focusout: check focus is really still inside.
  const focusInside = focus && typeof document !== 'undefined' && (ref.current?.contains(document.activeElement) ?? false);
  return pointer || focusInside;
}

/**
 * New items that arrive at the top of a newest-first list (History, Audit)
 * while `holding` are kept back, so rows below don't shift. They appear when
 * `reveal()` is called or when holding ends. Items below the first one on
 * screen (Load more) always show. `resetKey` (a filter) starts over.
 */
export function useHeldNew<T>(
  items: T[],
  idOf: (item: T) => string | number,
  holding: boolean,
  resetKey: unknown,
): { visible: T[]; held: number; reveal: () => void } {
  const shown = useRef<Set<string | number> | null>(null);
  const lastReset = useRef(resetKey);
  const [, rerender] = useState(0);
  if (lastReset.current !== resetKey) { lastReset.current = resetKey; shown.current = null; }

  let visible = items;
  if (holding && shown.current !== null && shown.current.size > 0) {
    const firstShown = items.findIndex(t => shown.current!.has(idOf(t)));
    if (firstShown > 0) visible = items.slice(firstShown);
  }
  if (!holding || shown.current === null) shown.current = new Set(items.map(idOf));
  else for (const t of visible) shown.current.add(idOf(t));

  const latest = useRef(items);
  latest.current = items;
  return {
    visible,
    held: items.length - visible.length,
    reveal: () => { shown.current = new Set(latest.current.map(idOf)); rerender(n => n + 1); },
  };
}
