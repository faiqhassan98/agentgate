import type { MouseEvent } from 'react';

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

