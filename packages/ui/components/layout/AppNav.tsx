'use client';

import { useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { Spinner } from '@/components/ui/Spinner';
import { useBrandLoader } from '@/components/brand/BrandLoaderProvider';

const LINKS = [
  { href: '/',        label: 'Pending approvals' },
  { href: '/history', label: 'Decision history' },
];

export function AppNav() {
  const pathname = usePathname();
  const router = useRouter();
  const { show, hide } = useBrandLoader();
  const [signingOut, setSigningOut] = useState(false);

  async function handleSignOut() {
    setSigningOut(true);
    const start = Date.now();
    show();
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } finally {
      const elapsed = Date.now() - start;
      // Navigate while overlay is still opaque, then reveal the new page
      setTimeout(() => {
        router.push('/login');
        setTimeout(() => {
          hide();
          setSigningOut(false);
        }, 120);
      }, Math.max(0, 900 - elapsed));
    }
  }

  return (
    <nav className="border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900">
      <div className="max-w-6xl mx-auto px-4">
        <div className="flex items-center gap-1 -mb-px">
          {/* Wordmark — gradient text, violet-to-brand. No link; purely decorative identity. */}
          <span className="mr-3 py-3 text-lg font-semibold font-space-grotesk tracking-[0.14em] select-none bg-gradient-to-r from-violet-600 to-brand-500 dark:from-violet-400 dark:to-brand-300 bg-clip-text text-transparent">
            PACTRA
          </span>

          {LINKS.map(({ href, label }) => {
            const active = pathname === href;
            return (
              <Link
                key={href}
                href={href}
                className={[
                  'inline-flex items-center px-3 py-3 text-sm font-medium border-b-2 transition-colors duration-150',
                  'focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 focus-visible:ring-inset rounded-t',
                  active
                    ? 'border-brand-500 text-brand-600 dark:text-brand-300 dark:border-brand-400'
                    : 'border-transparent text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:border-zinc-300 dark:hover:border-zinc-600',
                ].join(' ')}
                aria-current={active ? 'page' : undefined}
              >
                {label}
              </Link>
            );
          })}

          <div className="ml-auto pb-px">
            <button
              onClick={() => void handleSignOut()}
              disabled={signingOut}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-sm text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 disabled:opacity-60 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 focus-visible:ring-offset-1 rounded motion-safe:transition-colors motion-safe:duration-150"
            >
              {signingOut && <Spinner className="w-3.5 h-3.5" />}
              {signingOut ? 'Signing out…' : 'Sign out'}
            </button>
          </div>
        </div>
      </div>
    </nav>
  );
}
