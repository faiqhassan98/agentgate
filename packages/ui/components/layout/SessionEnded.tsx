'use client';

import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { usePathname } from 'next/navigation';
import { SWRConfig } from 'swr';
import { Button } from '@/components/ui/Button';
import { useDialogFocus } from '@/lib/useDialogFocus';
import { closeSessionDialog, goToSignIn, isSessionEnded, requestSignIn, showSessionBanner } from '@/lib/sessionEnd';
import { useSessionEnd } from '@/lib/useSessionEnd';

/**
 * Once the sign-in has ended, every SWR poll, focus refetch and error retry
 * stops: nothing more goes to the UI's API until the user signs in again
 * (a full page load, which starts the app afresh).
 */
const SWR_SESSION = { isPaused: isSessionEnded };

export function SessionSWRConfig({ children }: { children: ReactNode }) {
  return <SWRConfig value={SWR_SESSION}>{children}</SWRConfig>;
}

function LockIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="mt-0.5 shrink-0 text-warning">
      <rect x="4.5" y="10.5" width="15" height="10" rx="2" /><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />
    </svg>
  );
}

/**
 * Opens when the session ends, over everything (including an open decision
 * panel, which stays as it was underneath). "Stay on this page" closes it and
 * leaves the banner. If a typed rejection note would be lost, Sign in asks first.
 */
export function SessionEndedDialog() {
  const pathname = usePathname();
  const { ended, dialog } = useSessionEnd();
  const open = pathname !== '/login' && ended && dialog !== 'closed';
  const confirmLeave = dialog === 'confirm-leave';
  const ref = useRef<HTMLDivElement>(null);
  useDialogFocus({ open, containerRef: ref, onEscape: closeSessionDialog });

  // Switching to the "note will be lost" question: focus the dialog so its new
  // title and text are read, rather than staying silently on the button.
  const wasConfirm = useRef(confirmLeave);
  useLayoutEffect(() => {
    if (open && confirmLeave && !wasConfirm.current) ref.current?.focus();
    wasConfirm.current = confirmLeave;
  }, [open, confirmLeave]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/50 p-4">
      <div
        ref={ref}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="session-ended-title"
        aria-describedby="session-ended-text"
        tabIndex={-1}
        data-session-dialog={confirmLeave ? 'confirm-leave' : 'open'}
        className="w-full max-w-md rounded-lg border border-line bg-surface p-6 shadow-panel focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
      >
        <h2 id="session-ended-title" className="flex items-start gap-2 font-display text-lg font-semibold text-fg">
          <LockIcon />
          {confirmLeave ? 'Leave without sending your rejection note?' : 'Your session has ended'}
        </h2>
        <p id="session-ended-text" className="mt-2 text-sm text-fg-muted">
          {confirmLeave
            ? 'Your rejection note hasn’t been sent, and it isn’t kept when you sign in. Copy it first if you need it.'
            : 'Sign in again to continue. Nothing more is sent to the gateway until you do.'}
        </p>
        <div className="mt-6 flex flex-wrap justify-end gap-3">
          <Button onClick={closeSessionDialog}>Stay on this page</Button>
          <Button variant="primary" onClick={confirmLeave ? goToSignIn : requestSignIn} data-session-sign-in>
            {confirmLeave ? 'Sign in anyway' : 'Sign in'}
          </Button>
        </div>
      </div>
    </div>
  );
}

/** Stays at the top of the page once the session has ended. */
export function SessionEndedBanner() {
  const pathname = usePathname();
  const { ended } = useSessionEnd();
  const shown = pathname !== '/login' && ended;
  useLayoutEffect(() => (shown ? showSessionBanner() : undefined), [shown]);
  if (!shown) return null;
  return (
    <section
      aria-label="Session"
      data-session-banner
      className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-warning/40 bg-warning/10 px-4 py-3 text-sm text-fg backdrop-blur"
    >
      <p className="flex min-w-0 items-start gap-2">
        <LockIcon />
        <span>Your session has ended. Nothing more is sent to the gateway until you sign in again.</span>
      </p>
      <Button size="sm" onClick={requestSignIn}>Sign in</Button>
    </section>
  );
}
