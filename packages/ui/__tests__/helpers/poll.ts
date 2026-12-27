import { act } from '@testing-library/react';

/**
 * Runs every mounted usePoll once, the way the 5 s / 30 s / 60 s intervals
 * would: usePoll runs straight away when the tab becomes visible.
 */
export async function pollTick(): Promise<void> {
  await act(async () => { document.dispatchEvent(new Event('visibilitychange')); });
  // Let the fetches it started settle.
  await act(async () => { await new Promise(r => setTimeout(r, 0)); });
}

/**
 * Queue: one in six polls re-reads every loaded page (QUEUE_FULL_REFRESH_MS /
 * QUEUE_REFRESH_MS). Six polls in a row always include one.
 */
export async function queueFullRefresh(): Promise<void> {
  for (let i = 0; i < 6; i++) await pollTick();
}

/**
 * Moves the pointer and keyboard focus off the table, so held rows update
 * (no row moves under the pointer or the focus).
 */
export async function leave(root: Element, to?: HTMLElement): Promise<void> {
  await act(async () => {
    root.dispatchEvent(new PointerEvent('pointerleave', { bubbles: false }));
    if (to) to.focus();
    else (document.activeElement as HTMLElement | null)?.blur();
  });
}

/** The live table (Queue, History or Audit) that holds rows under the pointer/focus. */
export function holdRoot(): Element {
  const el = document.querySelector('[data-hold-root]');
  if (!el) throw new Error('no [data-hold-root] on screen');
  return el;
}

/** Leave the live table for the page heading. */
export async function leaveTable(): Promise<void> {
  await leave(holdRoot(), document.getElementById('page-heading') ?? undefined);
}
