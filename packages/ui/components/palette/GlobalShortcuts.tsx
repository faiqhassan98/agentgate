'use client';

import { useEffect, useState } from 'react';
import { isPaletteShortcut, singleKeyAllowed } from '@/lib/keyboard';
import { CommandPalette } from './CommandPalette';
import { ShortcutsDialog } from './ShortcutsDialog';

/**
 * App-wide keys (signed-in pages only):
 * - Ctrl+K (Cmd+K on Apple) opens the palette from anywhere, including from a
 *   text field or over the decision panel. It doesn't touch what was typed; on
 *   close, focus and the caret go back where they were.
 * - "?" opens the shortcuts list, but not while typing or with a dialog open.
 */
const OPEN_EVENT = 'pactra:open-command-palette';

/** For buttons (sidebar): opens the palette the same way Ctrl/Cmd+K does. */
export function openCommandPalette(): void {
  window.dispatchEvent(new Event(OPEN_EVENT));
}

export function GlobalShortcuts() {
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (isPaletteShortcut(e)) {
        e.preventDefault(); // the browser's own Ctrl+K (search bar) while the app has focus
        setPalette(true);
        return;
      }
      if (e.key === '?' && singleKeyAllowed(e)) {
        e.preventDefault();
        setHelp(true);
      }
    }
    const onOpen = () => setPalette(true);
    document.addEventListener('keydown', onKeyDown);
    window.addEventListener(OPEN_EVENT, onOpen);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      window.removeEventListener(OPEN_EVENT, onOpen);
    };
  }, []);

  return (
    <>
      <ShortcutsDialog open={help} onClose={() => setHelp(false)} />
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </>
  );
}
