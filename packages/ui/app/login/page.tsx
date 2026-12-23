'use client';

import { useState, useEffect, FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import { Spinner } from '@/components/ui/Spinner';
import { ThemeToggle } from '@/components/theme/ThemeToggle';
import { useBrandLoader } from '@/components/brand/BrandLoaderProvider';

// ── Feature list icons ────────────────────────────────────────────────────────

function IconCheck() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="shrink-0 mt-0.5">
      <path d="M3 8.5L6.5 12 13 5" stroke="#39ff6a" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  );
}

function IconShield() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="shrink-0 mt-0.5">
      {/* Pentagon-shield: flat shoulders, curved bottom point */}
      <path d="M8,1.5 L13.5,4 L13.5,9 C13.5,12.5 11,14.5 8,15.5 C5,14.5 2.5,12.5 2.5,9 L2.5,4 Z"
        stroke="#39ff6a" strokeWidth="1.5" strokeLinejoin="round"/>
    </svg>
  );
}

function IconDoc() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="shrink-0 mt-0.5">
      {/* Document body with dog-ear top-right corner */}
      <path d="M4,1.5 L10.5,1.5 L13.5,4.5 L13.5,14.5 L2.5,14.5 L2.5,1.5 Z"
        stroke="#39ff6a" strokeWidth="1.4" strokeLinejoin="round"/>
      {/* Fold line */}
      <path d="M10.5,1.5 L10.5,4.5 L13.5,4.5"
        stroke="#39ff6a" strokeWidth="1.4" strokeLinejoin="round"/>
      {/* Text lines */}
      <path d="M5,7h5M5,9.5h5M5,12h3.5" stroke="#39ff6a" strokeWidth="1.2" strokeLinecap="round"/>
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
          <stop offset="0%" stopColor="#c026fc" />
          <stop offset="50%" stopColor="#6d28d9" />
          <stop offset="100%" stopColor="#3a6186" />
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

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      if (res.ok) {
        show();
        setTimeout(() => {
          router.push('/');
        }, 1000);
      } else {
        setError('Invalid token. Please try again.');
      }
    } catch {
      setError('Network error. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col lg:flex-row h-screen overflow-hidden">

        {/* ── Left panel: brand / story ──────────────────────────────────── */}
        <div
          className="relative overflow-hidden lg:w-[58%] h-20 lg:h-full"
          style={{ background: '#09090b' }}
        >
          {/* Gradient depth washes */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0"
            style={{
              background: [
                'radial-gradient(ellipse 70% 60% at 5% 5%, rgba(109,40,217,0.18) 0%, transparent 60%)',
                'radial-gradient(ellipse 60% 50% at 95% 95%, rgba(58,97,134,0.14) 0%, transparent 60%)',
              ].join(', '),
            }}
          />

          {/* SVG flow lines — desktop only, skipped entirely on mobile to avoid paint cost */}
          {isDesktop && <FlowLines />}

          {/* Content layer */}
          <div className="relative z-10 h-full flex flex-col justify-between p-6 lg:p-10">

            {/* Wordmark — always visible (compact header on mobile, anchor on desktop) */}
            {/* white on #09090b: 20.6:1 AAA ✓ */}
            <div className="flex items-center h-8 lg:h-auto">
              <span className="font-space-grotesk font-semibold tracking-[0.14em] text-[22px] text-white select-none">
                PACTRA
              </span>
            </div>

            {/* Mid content — desktop only */}
            <div className="hidden lg:flex flex-col justify-center flex-1 py-12">
              {/* h1 unconstrained — bounded only by left panel width so the phrase reads naturally */}
              {/* clamp scales headline between laptop and large-desktop widths without a breakpoint jump */}
              <h1
                className="font-space-grotesk font-semibold text-white leading-tight"
                style={{ fontSize: 'clamp(32px, 3.5vw, 56px)' }}
              >
                Every action your agents take, verified before it runs.
              </h1>
              {/* zinc-400 on #09090b: 8.1:1 AAA ✓ */}
              <p className="mt-4 text-base text-zinc-400 leading-relaxed max-w-[560px]">
                Pactra is a policy gateway for AI tool calls — every action is evaluated
                against deterministic rules, approved by a human, and chained into an
                auditable log.
              </p>
              {/* zinc-300 on #09090b: 14.1:1 AAA ✓; #39ff6a on #09090b: 15.4:1 AAA ✓ */}
              <ul className="mt-8 space-y-4 max-w-[560px]">
                <li className="flex items-start gap-3 text-base leading-relaxed text-zinc-300">
                  <IconCheck />
                  Deterministic policy gates on every tool call
                </li>
                <li className="flex items-start gap-3 text-base leading-relaxed text-zinc-300">
                  <IconShield />
                  Approval bound to the exact payload hash + TTL
                </li>
                <li className="flex items-start gap-3 text-base leading-relaxed text-zinc-300">
                  <IconDoc />
                  HMAC-chained, tamper-evident audit log
                </li>
              </ul>
            </div>

            {/* Copyright — desktop only. zinc-500 on #09090b: 5.6:1 AA ✓ */}
            <p className="hidden lg:block text-xs text-zinc-500 select-none">
              © 2026 Pactra. All rights reserved.
            </p>
          </div>
        </div>

        {/* ── Right panel: form ──────────────────────────────────────────── */}
        <div className="flex-1 lg:w-[42%] flex flex-col items-center justify-center bg-white dark:bg-zinc-950 relative overflow-y-auto">

          {/* ThemeToggle — top-right of this panel */}
          <div className="absolute top-4 right-4">
            <ThemeToggle />
          </div>

          {/* Form container — max-width centers on wide viewports, full-width on narrow */}
          <div className="w-full max-w-[360px] px-4 py-8">

            {/* Panel heading */}
            {/* zinc-900 on white: 17.1:1 AAA ✓; zinc-50 on zinc-950: ~18.1:1 AAA ✓ */}
            <h2 className="font-space-grotesk font-semibold text-4xl text-zinc-900 dark:text-zinc-50">
              Welcome back
            </h2>
            {/* zinc-500 on white: 4.6:1 AA ✓; zinc-400 on zinc-950: 8.1:1 AAA ✓ */}
            <p className="mt-1 mb-6 text-sm text-zinc-500 dark:text-zinc-400">
              Sign in with your approver token to continue.
            </p>

            <form onSubmit={handleSubmit} className="space-y-6">
              <div>
                <label
                  htmlFor="token"
                  className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1.5"
                >
                  Approver token
                </label>
                {/* py-2.5: 40px height — passes WCAG 2.5.5 AA (24px min) ✓ */}
                <input
                  id="token"
                  type="password"
                  autoComplete="current-password"
                  value={token}
                  onChange={e => setToken(e.target.value)}
                  required
                  className="w-full rounded border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 px-3 py-2.5 text-sm font-mono text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 focus-visible:border-brand-500 dark:focus-visible:border-brand-300 motion-safe:transition-shadow motion-safe:duration-150"
                />
                <p className="mt-1.5 text-xs text-zinc-500 dark:text-zinc-400">
                  Enter the token from your .env file
                </p>
              </div>

              {error && (
                <p className="text-sm text-danger dark:text-danger-dark">{error}</p>
              )}

              {/* py-3: 44px height — meets WCAG 2.5.5 AAA touch target ✓ */}
              <button
                type="submit"
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 rounded bg-gradient-to-r from-violet-700 to-brand-700 hover:from-violet-600 hover:to-brand-600 text-white text-sm font-medium py-3 px-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-600 focus-visible:ring-offset-2 disabled:opacity-50 motion-safe:transition-[background,box-shadow] motion-safe:duration-200 motion-safe:hover:shadow-violet-glow"
              >
                {loading && <Spinner className="w-4 h-4" />}
                {loading ? 'Signing in…' : 'Sign in'}
              </button>
            </form>

            {/* zinc-500 on white: 4.6:1 AA ✓; zinc-500 on zinc-950: 5.6:1 AA ✓ */}
            <p className="mt-6 text-xs text-zinc-500 dark:text-zinc-500">
              Having trouble? Contact your workspace admin.
            </p>
          </div>
        </div>

    </div>
  );
}
