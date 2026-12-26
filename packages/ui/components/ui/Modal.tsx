'use client';

import { useId, useRef, type ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { useDialogFocus } from '@/lib/useDialogFocus';

interface Props {
  open: boolean;
  onClose: () => void;
  /** Labels the dialog. Visually hidden when `hideTitle` is set. */
  title: string;
  hideTitle?: boolean;
  /** Extra attributes for tests and styling hooks. */
  dataAttr?: string;
  className?: string;
  children: ReactNode;
}

/**
 * Centred modal dialog (command palette, shortcuts). Focus handling comes from
 * useDialogFocus: it stacks over an open Panel and hands focus back on close.
 * Not rendered at all while closed.
 */
export function Modal({ open, onClose, title, hideTitle = false, dataAttr, className, children }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useDialogFocus({ open, containerRef: ref, onEscape: onClose });
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-[60] flex items-start justify-center px-3 pt-[12vh] sm:px-6">
      <div aria-hidden="true" data-modal-backdrop="" onClick={onClose} className="absolute inset-0 bg-black/50" />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        {...(dataAttr ? { [`data-${dataAttr}`]: '' } : {})}
        className={cn(
          'relative w-full max-w-xl overflow-hidden rounded-xl border border-line bg-surface shadow-panel focus:outline-none',
          className,
        )}
      >
        <h2 id={titleId} className={hideTitle ? 'sr-only' : 'border-b border-line px-5 py-4 font-display text-base font-semibold text-fg'}>
          {title}
        </h2>
        {children}
      </div>
    </div>
  );
}
