import { isDialogOpen } from './useDialogFocus';

/** Focus is somewhere the user types: shortcuts must not steal those keys. */
export function isTypingTarget(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  if (el.isContentEditable) return true;
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement) return true;
  if (el instanceof HTMLInputElement) {
    return !['button', 'submit', 'reset', 'checkbox', 'radio', 'range', 'color', 'file', 'image'].includes(el.type);
  }
  return el.getAttribute('role') === 'combobox' || el.getAttribute('role') === 'textbox';
}

/** macOS/iOS: the palette uses Cmd+K; Ctrl+K there is the system "delete to end of line". */
export function isApplePlatform(): boolean {
  if (typeof navigator === 'undefined') return false;
  const p = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ?? navigator.platform ?? '';
  return /mac|iphone|ipad/i.test(p);
}

export function paletteShortcutLabel(): string {
  return isApplePlatform() ? '⌘K' : 'Ctrl+K';
}

/** Ctrl+K (Cmd+K on Apple) with no other modifier. */
export function isPaletteShortcut(e: KeyboardEvent): boolean {
  if (e.key.toLowerCase() !== 'k' || e.altKey || e.shiftKey) return false;
  return isApplePlatform() ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
}

/**
 * A plain single-key shortcut may run: no Ctrl/Cmd/Alt (those belong to the
 * browser, OS and screen readers), not while typing, not inside a dialog, and
 * not mid IME composition. Shift is allowed so "?" works.
 */
export function singleKeyAllowed(e: KeyboardEvent): boolean {
  if (e.defaultPrevented || e.isComposing || e.ctrlKey || e.metaKey || e.altKey) return false;
  if (isTypingTarget(e.target) || isTypingTarget(document.activeElement)) return false;
  return !isDialogOpen();
}
