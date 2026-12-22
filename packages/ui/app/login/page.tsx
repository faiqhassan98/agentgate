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

      {/* Theme toggle — top-right, same position as internal pages */}
      <div className="absolute top-4 right-4 z-10">
        <ThemeToggle />
      </div>

      {/* Corner radial glows — dark mode only, static (no animation, respects prefers-reduced-motion by being non-animated) */}
      <div
        aria-hidden="true"
        className="pointer-events-none hidden dark:block absolute -top-40 -left-40 w-[600px] h-[600px] rounded-full"
        style={{ background: 'radial-gradient(circle, rgba(109,40,217,0.18) 0%, transparent 70%)' }}
      />
      <div
        aria-hidden="true"
        className="pointer-events-none hidden dark:block absolute -bottom-40 -right-40 w-[500px] h-[500px] rounded-full"
        style={{ background: 'radial-gradient(circle, rgba(76,29,149,0.14) 0%, transparent 70%)' }}
      />

      {/* Sign-in card */}
      <div className="relative w-full max-w-sm rounded-lg border border-zinc-200 dark:border-white/10 bg-white dark:bg-white/[0.05] dark:backdrop-blur-md pt-8 pb-10 px-10 shadow-card dark:shadow-none">

        {/* Hero: brand loader + wordmark + tagline */}
        <div className="mb-8 flex flex-col items-center space-y-2">
          {/* Decorative brand mark — dark background baked into gif */}
          <img
            src="/pactra-loader.gif"
            aria-hidden="true"
            alt=""
            className="w-40 h-20 rounded-sm"
          />
          {/* Wordmark — Space Grotesk 700, gradient matches AppNav */}
          {/* violet-600→brand-500 light (floor 5.70:1 AA ✓); violet-400→brand-300 dark (floor 4.08:1 AA large-text ✓) */}
          <span className="text-6xl font-bold font-space-grotesk tracking-tight bg-gradient-to-r from-violet-600 to-brand-500 dark:from-violet-400 dark:to-brand-300 bg-clip-text text-transparent select-none">
            Pactra
          </span>
          <p className="text-sm text-zinc-500 dark:text-zinc-400 leading-snug text-center">
            Deterministic policy gates for AI agents.
          </p>
        </div>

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
            {/* zinc-500 on zinc-50: 4.88:1 AA ✓; zinc-400 on zinc-950: 8.12:1 AAA ✓ */}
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
      <p className="absolute bottom-6 text-xs text-zinc-400 dark:text-zinc-600 select-none">
        © 2026 Pactra. All rights reserved.
      </p>
    </div>
  );
}
