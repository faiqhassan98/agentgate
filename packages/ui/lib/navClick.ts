import type { MouseEvent, PointerEvent } from 'react';

/**
 * Should a link click show the page-change loader? Not for the current page,
 * and not when the browser opens the link elsewhere (ctrl/cmd/shift/alt or a
 * non-primary button). `href` may carry a query; only its path is compared.
 */
export function isPlainNavClick(e: MouseEvent, href: string, pathname: string): boolean {
  if (href.split('?')[0] === pathname) return false;
  return isPlainClick(e);
}

/** A primary-button click with no ctrl/cmd/shift/alt: the browser follows the link in place. */
export function isPlainClick(e: MouseEvent): boolean {
  if (e.defaultPrevented || e.button !== 0) return false;
  return !(e.metaKey || e.ctrlKey || e.shiftKey || e.altKey);
}

/**
 * Handlers that stop a plain mouse click from leaving focus on a link. Otherwise the
 * browser keeps focus there, and the next key press makes its focus-visible ring
 * appear. Only a click that began with a primary-button mouse pointerdown on the
 * same element counts: keyboard activation (Enter fires click with no pointer),
 * touch, pen and assistive-technology clicks keep focus exactly as before, and so
 * do modified clicks. A middle click never fires click at all.
 */
export function mouseClickBlur() {
  let pressed: EventTarget | null = null;
  return {
    onPointerDown(e: PointerEvent<HTMLElement>) {
      pressed = e.pointerType === 'mouse' && e.button === 0 ? e.currentTarget : null;
    },
    /** Call from onClick, after the link's own handling. */
    afterClick(e: MouseEvent<HTMLElement>) {
      const fromMouse = pressed === e.currentTarget && e.detail > 0;
      pressed = null;
      if (fromMouse && isPlainClick(e) && document.activeElement === e.currentTarget) e.currentTarget.blur();
    },
  };
}
