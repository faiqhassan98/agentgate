'use client';

import { useLayoutEffect, useRef, useState } from 'react';
import { cn } from '@/lib/cn';
import { focusEl, focusIsLost } from '@/lib/focus';
import { FetchError } from '@/lib/fetchJson';
import { GATEWAY_AUTH_TEXT, isGatewayBusy, isGatewayUnreachable } from '@/lib/gatewayErrors';
import { formatDateTime } from '@/lib/datetime';
import { requestSignIn } from '@/lib/sessionEnd';
import { useSessionBannerShown } from '@/lib/useSessionEnd';
import { Button } from './Button';
import { SafeText } from './SafeText';

interface Props {
  /** What failed to load, e.g. "Could not load the approval queue." */
  title: string;
  error: unknown;
  onRetry: () => void;
  compact?: boolean;
  /**
   * Where keyboard focus goes if it was in this box (on Retry) when the box
   * goes away, e.g. after a successful retry: something in the reloaded
   * content. Falls back to the enclosing dialog or <main>, never the body.
   */
  focusTarget?: () => HTMLElement | null;
  /** When the data behind this box last loaded, if it ever did (shown so old data is never taken as current). */
  lastOkAt?: number | null;
}

function AlertIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0 mt-0.5 text-danger">
      <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
    </svg>
  );
}

function UnplugIcon({ large }: { large: boolean }) {
  const size = large ? 28 : 16;
  return (
    <svg data-icon="unreachable" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0 mt-0.5 text-warning">
      <path d="m2 2 20 20" /><path d="M7 12 5.5 13.5a3.5 3.5 0 0 0 5 5L12 17" /><path d="m17 12 1.5-1.5a3.5 3.5 0 0 0-5-5L12 7" />
      <path d="m8 16 1.5-1.5" /><path d="M14.5 9.5 16 8" />
    </svg>
  );
}

function LockIcon({ large }: { large: boolean }) {
  const size = large ? 28 : 16;
  return (
    <svg data-icon="session-ended" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0 mt-0.5 text-warning">
      <rect x="4.5" y="10.5" width="15" height="10" rx="2" /><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />
    </svg>
  );
}

/**
 * Error with Retry. When the browser's sign-in has ended (the UI's own 401
 * UNAUTHENTICATED) it says so and offers Sign in instead: retrying can't help. When the UI's proxy couldn't reach the gateway at all
 * (GATEWAY_UNREACHABLE / GATEWAY_TIMEOUT) it shows a distinct state, so an
 * outage reads differently from a request the gateway refused.
 */
export function LoadError({ title, error, onRetry, compact = false, focusTarget, lastOkAt = null }: Props) {
  const boxRef = useRef<HTMLDivElement>(null);
  const targetRef = useRef(focusTarget);
  targetRef.current = focusTarget;
  // Panels cover the session banner, so a box inside one keeps its own Sign in.
  const [inDialog, setInDialog] = useState(false);
  useLayoutEffect(() => { setInDialog(!!boxRef.current?.closest('[role="dialog"]')); }, []);
  const bannerShown = useSessionBannerShown();

  const sessionEnded = error instanceof FetchError && error.sessionEnded;
  // Session ended with the banner's Sign in on screen: one line, nothing repeated.
  const brief = sessionEnded && bannerShown && !inDialog;
  // A layout cleanup runs before React removes the box's DOM, so whether focus
  // was inside it can still be read. The move waits for the commit to finish,
  // so the reloaded content exists, and happens only if nothing else took focus.
  useLayoutEffect(() => {
    const box = boxRef.current;
    const fallback = box?.parentElement?.closest<HTMLElement>('[role="dialog"], main') ?? null;
    return () => {
      if (!box || !box.contains(document.activeElement)) return;
      queueMicrotask(() => {
        if (!focusIsLost()) return;
        if (!focusEl(targetRef.current?.() ?? null)) focusEl(fallback);
      });
    };
  // Again when the box changes form (the brief session-ended line is another element).
  }, [brief]);

  const authFailed = error instanceof FetchError && error.code === 'GATEWAY_AUTH_FAILED';
  const detail = !sessionEnded && error instanceof Error ? error.message : null;
  const unreachable = isGatewayUnreachable(error);
  // 429: the gateway is limiting requests. Try again later; not an outage.
  const busy = !sessionEnded && isGatewayBusy(error);
  const kind = sessionEnded ? 'session' : unreachable ? 'unreachable' : busy ? 'busy' : 'error';
  const warningTone = sessionEnded || unreachable || busy;

  if (brief) {
    return (
      <div
        ref={boxRef}
        role="alert"
        data-error-kind={kind}
        data-error-brief=""
        className={cn(
          'flex items-start gap-2.5 text-sm text-fg-muted',
          compact ? 'mb-4 rounded-lg border border-warning/40 bg-warning/10 px-4 py-3' : 'justify-center py-16 px-4 text-center',
        )}
      >
        <LockIcon large={false} />
        <p className="min-w-0">
          Your session has ended, so this isn’t loaded or refreshed until you sign in again.
          {lastOkAt !== null && (
            <span data-last-ok className="ml-1 text-xs">
              Last successful check at <time dateTime={new Date(lastOkAt).toISOString()}>{formatDateTime(new Date(lastOkAt))}</time>.
            </span>
          )}
        </p>
      </div>
    );
  }

  return (
    <div
      ref={boxRef}
      role="alert"
      data-error-kind={kind}
      className={cn(
        compact
          ? cn('mb-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-3 rounded-lg border px-4 py-3 text-sm',
            warningTone ? 'border-warning/40 bg-warning/10' : 'border-danger/30 bg-danger/10')
          : 'flex flex-col items-center justify-center py-16 px-4 text-center',
      )}
    >
      <div className={cn('flex min-w-0 gap-2.5', !compact && 'flex-col items-center')}>
        {sessionEnded ? <LockIcon large={!compact} /> : unreachable ? <UnplugIcon large={!compact} /> : <AlertIcon />}
        <div className="min-w-0">
          {sessionEnded ? (
            <>
              <p className="font-medium text-fg">Your session has ended</p>
              <p className="mt-1 text-fg-muted">{title}</p>
              <p className={cn('mt-1 text-xs text-fg-muted', !compact && 'mx-auto max-w-sm')}>
                Sign in again to load it. Nothing is sent to the gateway until you do.
              </p>
            </>
          ) : busy ? (
            <>
              <p className="font-medium text-fg">The gateway is busy</p>
              <p className="mt-1 text-fg-muted">{title}</p>
              <p className={cn('mt-1 text-xs text-fg-muted', !compact && 'mx-auto max-w-sm')}>
                The gateway limits how many requests the UI can make at once. This will try again shortly.
              </p>
            </>
          ) : unreachable ? (
            <>
              <p className="font-medium text-fg">Can’t reach the Pactra gateway</p>
              <p className="mt-1 text-fg-muted">{title}</p>
              <p className={cn('mt-1 text-xs text-fg-muted', !compact && 'mx-auto max-w-sm')}>
                The UI is running, but the gateway didn’t answer. Nothing can be approved until it’s back.
              </p>
            </>
          ) : (
            <>
              <p className="font-medium text-danger">{title}</p>
              {authFailed && <p className="mt-1 text-fg-muted">{GATEWAY_AUTH_TEXT}</p>}
            </>
          )}
          {detail && <p className="mt-1 break-words font-mono text-xs text-fg-muted"><SafeText text={detail} /></p>}
          {lastOkAt !== null && (
            <p data-last-ok className="mt-1 text-xs text-fg-muted">
              Last successful check at <time dateTime={new Date(lastOkAt).toISOString()}>{formatDateTime(new Date(lastOkAt))}</time>.
            </p>
          )}
        </div>
      </div>
      <Button size="sm" onClick={sessionEnded ? requestSignIn : onRetry} className={cn('shrink-0', !compact && 'mt-4')}>
        {sessionEnded ? 'Sign in' : 'Retry'}
      </Button>
    </div>
  );
}
