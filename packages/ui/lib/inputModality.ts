import { isTypingTarget } from './keyboard';

/**
 * How the user is interacting right now, kept on <html data-input-modality>.
 * The `focus-visible:` Tailwind variant (tailwind.config.ts) draws focus rings
 * only when this isn't "pointer", so an element clicked with the mouse doesn't
 * get a ring at the next key press or when a dialog returns focus to it.
 * Nothing here moves or removes focus.
 */
export type InputModality = 'pointer' | 'keyboard';

export const MODALITY_ATTR = 'data-input-modality';

/** Keys that move focus or operate the focused control. */
const NAVIGATION_KEYS = new Set([
  'Tab', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
  'Home', 'End', 'PageUp', 'PageDown', 'Enter', ' ', 'Escape',
]);

/**
 * The mode a key press switches to, or null to leave it as it is. Letters,
 * modifiers alone and anything held with Ctrl, Cmd or Alt (shortcuts such as
 * Ctrl+K) never switch; Shift is allowed so Shift+Tab does. In a text field
 * only Tab switches: there Enter, Space, Escape and the arrow keys edit text
 * or work the field (the palette's search box), they don't move focus around
 * the page.
 */
export function modalityForKey(e: KeyboardEvent): InputModality | null {
  if (e.isComposing || e.ctrlKey || e.metaKey || e.altKey) return null;
  if (!NAVIGATION_KEYS.has(e.key)) return null;
  if (e.key !== 'Tab' && isTypingTarget(e.target)) return null;
  return 'keyboard';
}

function setModality(mode: InputModality) {
  const root = document.documentElement;
  if (root.getAttribute(MODALITY_ATTR) !== mode) root.setAttribute(MODALITY_ATTR, mode);
}

/**
 * Switch to keyboard mode from a keyboard shortcut that moved focus itself
 * (j/k in lib/useRowNavigation.ts), so the newly focused element shows its ring.
 * Letters don't switch the mode on their own (modalityForKey); the caller
 * decides, and only after focus actually moved.
 */
export function markKeyboardModality(): void {
  setModality('keyboard');
}

/**
 * Listen on the whole document, in the capture phase so a component that stops
 * an event can't hide it. Until the first pointer press the attribute is unset,
 * which styles exactly like keyboard mode. Returns a cleanup function.
 */
export function installInputModality(): () => void {
  const onPointerDown = () => setModality('pointer');
  const onKeyDown = (e: KeyboardEvent) => {
    const mode = modalityForKey(e);
    if (mode) setModality(mode);
  };
  document.addEventListener('pointerdown', onPointerDown, true);
  document.addEventListener('keydown', onKeyDown, true);
  return () => {
    document.removeEventListener('pointerdown', onPointerDown, true);
    document.removeEventListener('keydown', onKeyDown, true);
  };
}
