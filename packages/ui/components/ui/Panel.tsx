'use client';

import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { cn } from '@/lib/cn';
import { useDialogFocus } from '@/lib/useDialogFocus';

interface Props {
  open: boolean;
  onClose: () => void;
  /** Heading text; labels the dialog. */
  title: ReactNode;
  /** Small line above the title (badges). */
  eyebrow?: ReactNode;
  /** Line below the title. */
  subtitle?: ReactNode;
  /**
   * false while a request is in flight: Escape, the backdrop and the close
   * button then do nothing.
   */
  dismissible?: boolean;
  /** See useDialogFocus. */
  returnFocus?: () => HTMLElement | null;
  /** Pinned below the scrolling body (e.g. the decision buttons). */
  footer?: ReactNode;
  /** 'danger' marks the whole sheet (destructive actions). */
  tone?: 'default' | 'danger';
  children: ReactNode;
}

// useLayoutEffect on the client (portal target set before first paint); useEffect on the server, where neither runs.
const useClientLayoutEffect = typeof window === 'undefined' ? useEffect : useLayoutEffect;

/**
 * Right-hand modal sheet. Rendered through a portal into document.body, so a
 * parent's layout (e.g. space-y-* margins, transforms, overflow) can never
 * offset or clip the fixed backdrop and sheet.
 */
export function Panel({ open, onClose, title, eyebrow, subtitle, dismissible = true, returnFocus, footer, tone = 'default', children }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const tryClose = () => { if (dismissible) onClose(); };
  // No document on the server: the portal renders from the client's first layout pass.
  const [portalTarget, setPortalTarget] = useState<HTMLElement | null>(null);
  useClientLayoutEffect(() => setPortalTarget(document.body), []);

  // Gated on the portal so focus moves in only once the sheet exists (a panel can mount already open).
  useDialogFocus({ open: open && portalTarget !== null, containerRef: ref, onEscape: tryClose, returnFocus });

  if (!portalTarget) return null;
  return createPortal(
    <>
      <div
        data-panel-backdrop=""
        data-open={open || undefined}
        aria-hidden="true"
        onClick={tryClose}
        className={cn(
          'fixed inset-0 z-40 bg-black/50 motion-safe:transition-opacity motion-safe:duration-200',
          open ? 'opacity-100' : 'opacity-0 pointer-events-none',
        )}
      />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        data-tone={tone}
        aria-labelledby={titleId}
        tabIndex={-1}
        inert={!open}
        className={cn(
          'fixed right-0 top-0 z-50 flex h-full w-full max-w-xl flex-col border-l border-line bg-surface shadow-panel focus:outline-none',
          tone === 'danger' && 'border-t-4 border-t-danger',
          'motion-safe:transition-transform motion-safe:duration-[250ms] motion-safe:ease-out',
          open ? 'translate-x-0' : 'translate-x-full',
        )}
      >
        <div className={cn('flex items-start justify-between gap-3 border-b border-line px-6 py-5', tone === 'danger' && 'bg-danger/5')}>
          <div className="min-w-0 flex-1">
            {eyebrow && <div className="mb-1.5 flex flex-wrap items-center gap-2">{eyebrow}</div>}
            <h2 id={titleId} className="truncate font-mono text-base font-semibold text-fg">{title}</h2>
            {subtitle && <div className="mt-0.5 truncate font-mono text-xs text-fg-muted">{subtitle}</div>}
          </div>
          <button
            type="button"
            onClick={tryClose}
            aria-disabled={!dismissible || undefined}
            aria-label="Close panel"
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg',
              'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus motion-safe:transition-colors motion-safe:duration-150',
              !dismissible && 'opacity-50 cursor-not-allowed',
            )}
          >
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M1 1l12 12M13 1L1 13" />
            </svg>
          </button>
        </div>
        <div data-panel-body className="flex-1 overflow-y-auto">{children}</div>
        {footer && <div data-panel-footer className="border-t border-line bg-surface px-6 py-4">{footer}</div>}
      </div>
    </>,
    portalTarget,
  );
}
