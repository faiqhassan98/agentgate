'use client';

import { useState, FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import { Spinner } from '@/components/ui/Spinner';
import { ThemeToggle } from '@/components/theme/ThemeToggle';

export default function LoginPage() {
  const router = useRouter();
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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
        router.push('/');
        router.refresh();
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
    <div className="relative min-h-screen flex flex-col items-center justify-center bg-zinc-50 dark:bg-zinc-950 overflow-hidden">

      {/* Theme toggle — top-right */}
      <div className="absolute top-4 right-4 z-10">
        <ThemeToggle />
      </div>

      {/* Background layer 1: gradient mesh — dark mode only */}
      {/* Replaces the two corner blobs with a full-viewport multi-radial treatment */}
      <div
        aria-hidden="true"
        className="pointer-events-none hidden dark:block absolute inset-0"
        style={{
          background: [
            'radial-gradient(ellipse 80% 50% at 20% 10%, rgba(109,40,217,0.12) 0%, transparent 60%)',
            'radial-gradient(ellipse 60% 40% at 80% 15%, rgba(76,29,149,0.08) 0%, transparent 60%)',
            'radial-gradient(ellipse 50% 60% at 50% 90%, rgba(109,40,217,0.07) 0%, transparent 60%)',
            'radial-gradient(ellipse 40% 30% at 10% 70%, rgba(139,92,246,0.06) 0%, transparent 60%)',
          ].join(', '),
        }}
      />

      {/* Background layer 2: dot grid — light mode (dark dots at 7% opacity) */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 dark:hidden"
        style={{
          backgroundImage: 'radial-gradient(circle, rgba(0,0,0,0.07) 1px, transparent 1px)',
          backgroundSize: '32px 32px',
        }}
      />

      {/* Background layer 2: dot grid — dark mode (white dots at 5% opacity) */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 hidden dark:block"
        style={{
          backgroundImage: 'radial-gradient(circle, rgba(255,255,255,0.05) 1px, transparent 1px)',
          backgroundSize: '32px 32px',
        }}
      />

      {/* Hero lockup — lives on page background, above the card */}
      {/* violet-600→brand-500 light (floor 5.43:1 AA ✓ large text); violet-400→brand-300 dark (floor 4.86:1 AA ✓ large text) */}
      <div className="flex flex-col items-center mb-8 z-10">
        <span className="text-6xl font-semibold font-space-grotesk tracking-[0.14em] select-none bg-gradient-to-r from-violet-600 to-brand-500 dark:from-violet-400 dark:to-brand-300 bg-clip-text text-transparent">
          PACTRA
        </span>
        {/* zinc-500 on zinc-50: 4.88:1 AA ✓; zinc-400 on zinc-950: 8.12:1 AAA ✓ */}
        <p className="mt-2 text-xs tracking-wide uppercase text-zinc-500 dark:text-zinc-400">
          Deterministic policy gates for AI agents
        </p>
      </div>

      {/* Sign-in card — form only */}
      <div className="relative z-10 w-full max-w-sm rounded-lg border border-zinc-200 dark:border-white/10 bg-white dark:bg-white/[0.05] dark:backdrop-blur-md pt-8 pb-10 px-10 shadow-card dark:shadow-none">
        <form onSubmit={handleSubmit} className="space-y-6">
          <div>
            <label
              htmlFor="token"
              className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-1.5"
            >
              Approver token
            </label>
            <input
              id="token"
              type="password"
              autoComplete="current-password"
              value={token}
              onChange={e => setToken(e.target.value)}
              required
              className="w-full rounded border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 px-3 py-2 text-sm font-mono text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 focus-visible:border-brand-500 dark:focus-visible:border-brand-300 motion-safe:transition-shadow motion-safe:duration-150"
            />
            <p className="mt-1.5 text-xs text-zinc-500 dark:text-zinc-400">
              Enter the token from your .env file
            </p>
          </div>

          {error && (
            <p className="text-sm text-danger dark:text-danger-dark">{error}</p>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full inline-flex items-center justify-center gap-2 rounded bg-gradient-to-r from-violet-700 to-brand-700 hover:from-violet-600 hover:to-brand-600 text-white text-sm font-medium py-2.5 px-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-600 focus-visible:ring-offset-2 disabled:opacity-50 motion-safe:transition-[background,box-shadow] motion-safe:duration-200 motion-safe:hover:shadow-violet-glow"
          >
            {loading && <Spinner className="w-4 h-4" />}
            {loading ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </div>

      {/* Footer */}
      <p className="absolute bottom-6 text-xs text-zinc-400 dark:text-zinc-600 select-none z-10">
        © 2026 Pactra. All rights reserved.
      </p>
    </div>
  );
}
