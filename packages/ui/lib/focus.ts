/**
 * Keyboard focus has nowhere useful to be: on the page body, on an element
 * that was removed, or on a control that just became natively disabled
 * (browsers then drop focus to the body on their next update).
 */
export function focusIsLost(): boolean {
  if (typeof document === 'undefined') return false;
  const a = document.activeElement as (HTMLElement & { disabled?: boolean }) | null;
  return !a || a === document.body || !a.isConnected || a.disabled === true;
}

/** Focus without scrolling the page more than needed. */
export function focusEl(el: HTMLElement | null | undefined): boolean {
  if (!el || !el.isConnected) return false;
  el.focus({ preventScroll: false });
  return document.activeElement === el;
}

/** The Retry button of an error box (LoadError) inside `root`, if one is showing. */
export function retryButtonIn(root: ParentNode | null | undefined): HTMLElement | null {
  return root?.querySelector<HTMLElement>('[data-error-kind] button') ?? null;
}
