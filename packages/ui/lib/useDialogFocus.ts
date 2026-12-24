import { useEffect, useRef, type RefObject } from 'react';
import { PAGE_HEADING_ID } from './pageHeading';

export { PAGE_HEADING_ID };

const FOCUSABLE = [
  'a[href]', 'button:not([disabled])', 'input:not([disabled])', 'select:not([disabled])',
  'textarea:not([disabled])', 'summary', '[tabindex]:not([tabindex="-1"])',
].join(',');

function focusables(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE))
    .filter(el => !el.closest('[hidden],[inert],[aria-hidden="true"]'));
}

interface Options {
  open: boolean;
  containerRef: RefObject<HTMLElement | null>;
  /** Called on Escape. The caller decides whether that closes anything. */
  onEscape: () => void;
  /**
   * Where focus goes on close. Defaults to whatever had focus when the dialog
   * opened. If that element is gone (e.g. its row was refreshed away), focus
   * moves to the page heading instead.
   */
  returnFocus?: () => HTMLElement | null;
}

/**
 * Modal focus handling shared by Panel and the nav drawer: moves focus into the
 * dialog on open, keeps Tab/Shift+Tab inside it, reports Escape, locks page
 * scroll, and returns focus when it closes.
 */
export function useDialogFocus({ open, containerRef, onEscape, returnFocus }: Options): void {
  const onEscapeRef = useRef(onEscape);
  const returnFocusRef = useRef(returnFocus);
  useEffect(() => {
    onEscapeRef.current = onEscape;
    returnFocusRef.current = returnFocus;
  });

  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const container = containerRef.current;
    container?.focus();

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onEscapeRef.current();
        return;
      }
      if (e.key !== 'Tab' || !container) return;
      const items = focusables(container);
      if (items.length === 0) {
        e.preventDefault();
        container.focus();
        return;
      }
      const first = items[0]!;
      const last = items[items.length - 1]!;
      const active = document.activeElement;
      const inside = active instanceof Node && container.contains(active);
      if (e.shiftKey && (!inside || active === first || active === container)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && (!inside || active === last)) {
        e.preventDefault();
        first.focus();
      }
    }

    document.addEventListener('keydown', onKeyDown);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prevOverflow;
      const target = returnFocusRef.current?.() ?? opener;
      if (target && target.isConnected && target !== document.body) {
        target.focus();
      } else {
        document.getElementById(PAGE_HEADING_ID)?.focus();
      }
    };
  }, [open, containerRef]);
}
