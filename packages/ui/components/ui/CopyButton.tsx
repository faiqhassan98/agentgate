'use client';

import { useEffect, useRef, useState } from 'react';
import { Button } from './Button';
import { cn } from '@/lib/cn';

interface Props {
  /** The exact text put on the clipboard. */
  text: string;
  /** Accessible name, e.g. "Copy event hash". The visible label stays "Copy". */
  label: string;
  className?: string;
}

/** How long "Copied." stays before the status clears. */
export const COPY_STATUS_MS = 2000;

/**
 * Copy with a visible and announced confirmation ("Copied." in a role=status
 * region), or a plain failure message if the clipboard refuses.
 */
export function CopyButton({ text, label, className }: Props) {
  const [state, setState] = useState<'ok' | 'failed' | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState('ok');
    } catch {
      setState('failed');
    }
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setState(null), COPY_STATUS_MS);
  }

  return (
    <span className={cn('inline-flex shrink-0 items-center gap-2', className)}>
      <Button size="sm" aria-label={label} onClick={() => void copy()}>Copy</Button>
      <span role="status" data-copy-status className="min-w-[3.5rem] text-xs text-fg-muted">
        {state === 'ok' ? 'Copied.' : state === 'failed' ? 'Copy failed. Select the text to copy it.' : ''}
      </span>
    </span>
  );
}
