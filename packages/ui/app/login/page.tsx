'use client';

import { useState, useEffect, useLayoutEffect, useRef, FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import { safeNext } from '@/lib/nextPath';
import { INVALID_TOKEN_TEXT, errorCode, loginErrorText } from '@/lib/loginErrors';
import { ThemeToggle } from '@/components/theme/ThemeToggle';
import { useBrandLoader } from '@/components/brand/BrandLoaderProvider';
import { Wordmark } from '@/components/brand/Wordmark';
import { Button } from '@/components/ui/Button';

// ── Feature list icons ────────────────────────────────────────────────────────

function IconCheck() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="mt-0.5 shrink-0 text-success">
      <path d="M3 8.5L6.5 12 13 5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  );
}

function IconShield() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="mt-0.5 shrink-0 text-success">
      {/* Pentagon-shield: flat shoulders, curved bottom point */}
      <path d="M8,1.5 L13.5,4 L13.5,9 C13.5,12.5 11,14.5 8,15.5 C5,14.5 2.5,12.5 2.5,9 L2.5,4 Z"
        stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round"/>
    </svg>
  );
}

function IconDoc() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="mt-0.5 shrink-0 text-success">
      {/* Document body with dog-ear top-right corner */}
      <path d="M4,1.5 L10.5,1.5 L13.5,4.5 L13.5,14.5 L2.5,14.5 L2.5,1.5 Z"
        stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round"/>
      {/* Fold line */}
      <path d="M10.5,1.5 L10.5,4.5 L13.5,4.5"
        stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round"/>
      {/* Text lines */}
      <path d="M5,7h5M5,9.5h5M5,12h3.5" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round"/>
    </svg>
  );
}

// ── SVG flow lines ────────────────────────────────────────────────────────────

function FlowLines() {
  return (
    <svg
      aria-hidden="true"
      style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', pointerEvents: 'none' }}
      viewBox="0 0 1000 1000"
      preserveAspectRatio="xMidYMid slice"
    >
      <defs>
        <linearGradient id="flowGradient" x1="0" y1="0" x2="1000" y2="1000" gradientUnits="userSpaceOnUse">
          <stop offset="0%" style={{ stopColor: 'rgb(var(--brand-magenta))' }} />
          <stop offset="100%" style={{ stopColor: 'rgb(var(--brand-violet))' }} />
        </linearGradient>
        <filter id="glow" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="3" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <style>{`
          .flow-animated { display: none; }
          @media (prefers-reduced-motion: no-preference) {
            .flow-animated { display: block; }
            @keyframes dash { to { stroke-dashoffset: -1560; } }
            .f1 { animation: dash 7s   linear -1.3s infinite; }
            .f2 { animation: dash 8.2s linear -3.7s infinite; }
            .f3 { animation: dash 9.5s linear -2.1s infinite; }
            .f4 { animation: dash 11s  linear -5.5s infinite; }
          }
        `}</style>
      </defs>

      {/* Path 1 */}
      <path d="M-20,180 C220,120 480,380 630,290 S960,480 1020,640"
        fill="none" stroke="url(#flowGradient)" strokeWidth="1.3" strokeOpacity="0.13" />
      <path className="flow-animated f1"
        d="M-20,180 C220,120 480,380 630,290 S960,480 1020,640"
        fill="none" stroke="url(#flowGradient)" strokeWidth="2"
        strokeDasharray="60 1500" strokeDashoffset="0" filter="url(#glow)" strokeOpacity="0.85" />

      {/* Path 2 */}
      <path d="M-20,460 C170,340 350,560 540,460 S820,250 1020,180"
        fill="none" stroke="url(#flowGradient)" strokeWidth="1.3" strokeOpacity="0.13" />
      <path className="flow-animated f2"
        d="M-20,460 C170,340 350,560 540,460 S820,250 1020,180"
        fill="none" stroke="url(#flowGradient)" strokeWidth="2"
        strokeDasharray="60 1500" strokeDashoffset="0" filter="url(#glow)" strokeOpacity="0.85" />

      {/* Path 3 */}
      <path d="M200,-20 C260,200 340,400 440,610 S580,820 640,1020"
        fill="none" stroke="url(#flowGradient)" strokeWidth="1.3" strokeOpacity="0.13" />
      <path className="flow-animated f3"
        d="M200,-20 C260,200 340,400 440,610 S580,820 640,1020"
        fill="none" stroke="url(#flowGradient)" strokeWidth="2"
        strokeDasharray="60 1500" strokeDashoffset="0" filter="url(#glow)" strokeOpacity="0.85" />

      {/* Path 4 */}
      <path d="M520,-20 C560,280 460,500 510,710 S640,870 700,1020"
        fill="none" stroke="url(#flowGradient)" strokeWidth="1.3" strokeOpacity="0.13" />
      <path className="flow-animated f4"
        d="M520,-20 C560,280 460,500 510,710 S640,870 700,1020"
        fill="none" stroke="url(#flowGradient)" strokeWidth="2"
        strokeDasharray="60 1500" strokeDashoffset="0" filter="url(#glow)" strokeOpacity="0.85" />
    </svg>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────

export default function LoginPage() {
  const router = useRouter();
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  /** Synchronous guard: one sign-in request at a time (Enter held down, double clicks). */
  const submitting = useRef(false);
  const tokenRef = useRef<HTMLInputElement>(null);
  /** Bumped on a wrong token, so focus goes back to the field each time. */
  const [rejectedAt, setRejectedAt] = useState(0);
  const { show, hide } = useBrandLoader();
  const [isDesktop, setIsDesktop] = useState(false);

  // Destination-driven reveal: hide the loader once this page has mounted
  useEffect(() => { hide(); }, [hide]);

  useEffect(() => {
    const mq = window.matchMedia('(min-width: 1024px)');
    setIsDesktop(mq.matches);
    const handler = (e: MediaQueryListEvent) => setIsDesktop(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  // After a wrong token: back to the field, its text selected to retype.
  useLayoutEffect(() => {
    if (rejectedAt === 0) return;
    tokenRef.current?.focus();
    tokenRef.current?.select();
  }, [rejectedAt]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting.current) return;
    submitting.current = true;
    let signedIn = false;
    setError(null);
    setLoading(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      if (res.ok) {
        signedIn = true;
        show();
        setTimeout(() => {
          // Back to the page the user came from, only if it is on the allowlist (exact match).
          router.push(safeNext(new URLSearchParams(window.location.search).get('next')));
        }, 1000);
      } else {
        // A 500 may carry a setup code (APP_URL missing or invalid) worth explaining.
        const code = res.status === 500 ? await errorCode(res) : null;
        setError(loginErrorText(res.status, res.headers.get('retry-after'), code));
        // Only a wrong token sends focus back to the field; otherwise the button keeps it.
        if (res.status === 401) setRejectedAt(Date.now());
      }
    } catch {
      // The button keeps focus (it stayed focusable while busy).
      setError('Network error. Please try again.');
    } finally {
      // Signed in: stay busy until the page changes, so it can't be sent twice.
      if (!signedIn) {
        submitting.current = false;
        setLoading(false);
      }
    }
  }

  return (
    <div data-login-page="" className="flex h-screen flex-col overflow-hidden lg:flex-row">

        {/* ── Left panel: brand / story. Always dark: the `dark` class scopes the dark tokens here. ── */}
        <div className="dark relative h-20 overflow-hidden bg-canvas lg:h-full lg:w-[58%]">
          {/* Gradient depth washes */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0"
            style={{
              background: [
                'radial-gradient(ellipse 70% 60% at 5% 5%, rgb(var(--brand-violet) / 0.16) 0%, transparent 60%)',
                'radial-gradient(ellipse 60% 50% at 95% 95%, rgb(var(--brand-magenta) / 0.12) 0%, transparent 60%)',
              ].join(', '),
            }}
          />

          {/* SVG flow lines — desktop only, skipped entirely on mobile to avoid paint cost */}
          {isDesktop && <FlowLines />}

          <div className="relative z-10 flex h-full flex-col justify-between p-6 lg:p-10">
            <div className="flex h-8 items-center lg:h-auto">
              <Wordmark className="text-[22px]" />
            </div>

            <div className="hidden flex-1 flex-col justify-center py-12 lg:flex">
              {/* Two fixed lines at lg+. The size tracks the column's content width
                  (58vw minus 2 x 40px padding) so the longer line never wraps or
                  reaches the edge. The longer line is about 14.5em wide in Bricolage
                  semibold, so dividing by 16 fills about 91% of the column. */}
              <h1
                data-login-headline
                className="font-display font-semibold leading-tight text-fg"
                style={{ fontSize: 'clamp(24px, calc((58vw - 80px) / 16), 60px)' }}
              >
                <span className="block whitespace-nowrap">Every action your agents take,</span>
                <span className="block whitespace-nowrap">verified before it runs.</span>
              </h1>
              <p className="mt-4 max-w-[560px] text-base leading-relaxed text-fg-muted">
                Pactra is a policy gateway for AI tool calls — every action is evaluated
                against deterministic rules, approved by a human, and chained into an
                auditable log.
              </p>
              <ul className="mt-8 max-w-[560px] space-y-4">
                <li className="flex items-start gap-3 text-base leading-relaxed text-fg">
                  <IconCheck />
                  Deterministic policy gates on every tool call
                </li>
                <li className="flex items-start gap-3 text-base leading-relaxed text-fg">
                  <IconShield />
                  Approval bound to the exact payload hash + TTL
                </li>
                <li className="flex items-start gap-3 text-base leading-relaxed text-fg">
                  <IconDoc />
                  HMAC-chained, tamper-evident audit log
                </li>
              </ul>
            </div>

            <p className="hidden select-none text-xs text-fg-subtle lg:block">
              © 2026 Pactra. All rights reserved.
            </p>
          </div>
        </div>

        {/* ── Right panel: form (follows the chosen theme) ── */}
        <div className="relative flex flex-1 flex-col items-center justify-center overflow-y-auto bg-surface lg:w-[42%]">
          <div className="absolute right-4 top-4">
            <ThemeToggle />
          </div>

          <div className="w-full max-w-[360px] px-4 py-8">
            <h2 className="font-display text-4xl font-semibold text-fg">
              Welcome back
            </h2>
            <p className="mb-6 mt-1 text-sm text-fg-muted">
              Sign in with your approver token to continue.
            </p>

            <form onSubmit={handleSubmit} className="space-y-6">
              <div>
                <label htmlFor="token" className="mb-1.5 block text-sm font-medium text-fg">
                  Approver token
                </label>
                <input
                  ref={tokenRef}
                  id="token"
                  type="password"
                  autoComplete="current-password"
                  value={token}
                  onChange={e => setToken(e.target.value)}
                  required
                  aria-describedby={error ? 'token-hint token-error' : 'token-hint'}
                  aria-invalid={error === INVALID_TOKEN_TEXT || undefined}
                  className="w-full rounded-md border border-field bg-surface-2 px-3 py-2.5 font-mono text-sm text-fg focus:outline-none focus-visible:border-focus focus-visible:ring-2 focus-visible:ring-focus motion-safe:transition-shadow motion-safe:duration-150"
                />
                <p id="token-hint" className="mt-1.5 text-xs text-fg-muted">
                  Enter the token from your .env file
                </p>
              </div>

              {error && (
                <p id="token-error" role="alert" className="text-sm text-danger">{error}</p>
              )}

              <Button type="submit" variant="primary" size="lg" loading={loading} className="w-full">
                {loading ? 'Signing in…' : 'Sign in'}
              </Button>
            </form>

            <p className="mt-6 text-xs text-fg-muted">
              Having trouble? Contact your workspace admin.
            </p>
          </div>
        </div>

    </div>
  );
}
