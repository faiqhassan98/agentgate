'use client';

import { useEffect, useRef, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { cn } from '@/lib/cn';
import { useDialogFocus } from '@/lib/useDialogFocus';
import { useBrandLoader } from '@/components/brand/BrandLoaderProvider';
import { isPlainNavClick } from '@/lib/navClick';
import { paletteShortcutLabel } from '@/lib/keyboard';
import { openCommandPalette } from '@/components/palette/GlobalShortcuts';
import { useToast } from '@/components/ui/Toast';
import { hardNavigate } from '@/lib/hardNavigate';
import { Wordmark } from '@/components/brand/Wordmark';
import { ThemeToggle } from '@/components/theme/ThemeToggle';
import { Spinner } from '@/components/ui/Spinner';
import { uncheckedCount } from '@/components/ui/UnverifiedBanner';
import { SystemStatusStrip } from './SystemStatusStrip';
import useSWR from 'swr';
import { usePollWhileFailing } from '@/lib/usePoll';
import { QUEUE_PAGE_SIZE, QUEUE_URL, fetchRunsPage, type RunsPage } from '@/lib/queuePage';

/** How often the sidebar's pending count refreshes, on every page. */
export const PENDING_COUNT_REFRESH_MS = 15_000;

/**
 * Pending approvals for the sidebar: exact when the queue fits on its first
 * page, "25+" when there is a next page, "N+" when the gateway stopped checking
 * rows before the page was full, says the list may be incomplete or has rows it
 * hasn't checked yet, nothing while loading or when it never loaded. If a refresh fails, the last count stays, marked "?" and
 * spoken as not up to date, rather than vanishing (which reads as none pending).
 * Uses the Queue table's page-1 key, so on the Queue page it shares its cache.
 */
function usePendingCount(): { text: string; spoken: string; stale: boolean } | null {
  const { data, error, mutate } = useSWR<RunsPage>(QUEUE_URL, fetchRunsPage, { refreshInterval: PENDING_COUNT_REFRESH_MS, shouldRetryOnError: false });
  usePollWhileFailing(error, () => mutate(), PENDING_COUNT_REFRESH_MS);
  if (!data || !Array.isArray(data.data?.runs)) return null;
  const stale = error !== undefined;
  const n = data.data.runs.length;
  // The gateway stopped checking rows before page 1 was full (junk rows in its database): at
  // least n, never a wrong exact count.
  if (data.data.scan_stopped_early) return { text: `${n}+`, spoken: `at least ${n} pending`, stale };
  // The list may be missing runs (the gateway's run index is still being built, or it hasn't
  // checked every row yet): at least n.
  if (data.data.incomplete === true || uncheckedCount(data.data) > 0) return { text: `${n}+`, spoken: `at least ${n} pending`, stale };
  if (data.data.next_cursor) return { text: `${QUEUE_PAGE_SIZE}+`, spoken: `more than ${QUEUE_PAGE_SIZE} pending`, stale };
  if (n === 0) return stale ? { text: '0', spoken: 'none pending', stale } : null;
  return { text: String(n), spoken: `${n} pending`, stale };
}

const COLLAPSED_KEY = 'pactra.sidebar.collapsed';

const iconProps = {
  width: 16, height: 16, viewBox: '0 0 20 20', fill: 'none', stroke: 'currentColor',
  strokeWidth: 1.6, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true,
};

const NAV: { href: string; label: string; icon: ReactNode }[] = [
  {
    href: '/', label: 'Queue',
    icon: <svg {...iconProps}><path d="M3 11h4l1.5 2.5h3L13 11h4" /><path d="M5 4h10l2 7v5H3v-5l2-7Z" /></svg>,
  },
  {
    href: '/history', label: 'History',
    icon: <svg {...iconProps}><circle cx="10" cy="10" r="7" /><path d="M10 6v4l2.5 2" /></svg>,
  },
  {
    href: '/audit', label: 'Audit log',
    icon: <svg {...iconProps}><path d="M10 2.5 16 5v4.5c0 3.8-2.6 6.6-6 8-3.4-1.4-6-4.2-6-8V5l6-2.5Z" /><path d="M7.5 10l2 2 3.5-4" /></svg>,
  },
  {
    href: '/system', label: 'System health',
    icon: <svg {...iconProps}><path d="M2.5 10h3l2-4.5 3 9 2-4.5h5" /></svg>,
  },
];

/** Opens the command palette for pointer and touch users (the keyboard way is Ctrl/Cmd+K). */
function PaletteButton({ collapsed }: { collapsed: boolean }) {
  const [shortcut, setShortcut] = useState<string | null>(null);
  useEffect(() => setShortcut(paletteShortcutLabel()), []);
  return (
    <button
      type="button"
      onClick={() => openCommandPalette()}
      aria-label={collapsed ? 'Command palette' : undefined}
      aria-keyshortcuts={shortcut === '⌘K' ? 'Meta+K' : 'Control+K'}
      title={collapsed ? `Command palette${shortcut ? ` (${shortcut})` : ''}` : undefined}
      className={cn(
        'inline-flex w-full items-center gap-2.5 rounded-md p-2 text-left text-sm text-fg-muted hover:bg-surface-2 hover:text-fg',
        'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus motion-safe:transition-colors motion-safe:duration-150',
        collapsed && 'justify-center',
      )}
    >
      <svg {...iconProps}><circle cx="9" cy="9" r="5.5" /><path d="m13 13 4 4" /></svg>
      {!collapsed && (
        <span className="flex min-w-0 flex-1 items-center justify-between gap-2">
          <span className="whitespace-nowrap">Command palette</span>
          {shortcut && <kbd className="shrink-0 whitespace-nowrap rounded border border-line-strong px-1 font-mono text-[11px] text-fg-muted">{shortcut}</kbd>}
        </span>
      )}
    </button>
  );
}

function NavLinks({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const pathname = usePathname();
  const { show } = useBrandLoader();
  const pending = usePendingCount();

  return (
    <nav aria-label="Main">
      <ul className="flex flex-col gap-0.5">
        {NAV.map(({ href, label, icon }) => {
          const active = pathname === href;
          return (
            <li key={href}>
              <Link
                href={href}
                aria-current={active ? 'page' : undefined}
                // Collapsed, the only visible text is the count badge, so the name
                // spells it out. Expanded, the name comes from the visible text
                // ("Queue 3") plus a hidden " pending" (WCAG 2.5.3, label in name).
                aria-label={collapsed && href === '/' && pending ? `${label}, ${pending.spoken}${pending.stale ? ', not up to date' : ''}` : undefined}
                title={collapsed ? label : undefined}
                onClick={(e) => {
                  if (isPlainNavClick(e, href, pathname)) show();
                  if (!e.metaKey && !e.ctrlKey && !e.shiftKey) onNavigate?.();
                }}
                className={cn(
                  'flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13.5px]',
                  'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus motion-safe:transition-colors motion-safe:duration-150',
                  active ? 'bg-surface-2 font-medium text-fg' : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
                  collapsed && 'justify-center px-0',
                )}
              >
                <span className={cn('relative', active ? 'text-brand-magenta' : 'text-fg-subtle')}>
                  {icon}
                  {href === '/' && pending && collapsed && (
                    <span aria-hidden="true" data-pending-count data-stale={pending.stale || undefined} className="absolute -right-2.5 -top-2 rounded-full bg-brand-violet px-1 text-[10px] font-semibold leading-4 text-white">
                      {pending.text}{pending.stale && '?'}
                    </span>
                  )}
                </span>
                <span className={collapsed ? 'sr-only' : undefined}>{label}</span>
                {href === '/' && pending && !collapsed && (
                  <>
                    {' '}
                    <span data-pending-count data-stale={pending.stale || undefined} title={pending.stale ? 'Not up to date: the last refresh failed' : undefined}
                      className="ml-auto rounded-full bg-brand-violet/15 px-1.5 text-[11px] font-semibold tabular-nums leading-5 text-brand-violet">
                      {/* Out of date: a question mark, not colour alone. */}
                      {pending.text}{pending.stale && '?'}<span className="sr-only">{pending.stale ? ' pending, not up to date' : ' pending'}</span>
                    </span>
                  </>
                )}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

function SignOutButton({ collapsed }: { collapsed: boolean }) {
  const { show, hide } = useBrandLoader();
  const toast = useToast();
  const [signingOut, setSigningOut] = useState(false);

  // Back after signing out can restore this page from the bfcache with the
  // button still in its "Signing out…" state.
  useEffect(() => {
    const onPageShow = (e: PageTransitionEvent) => { if (e.persisted) setSigningOut(false); };
    window.addEventListener('pageshow', onPageShow);
    return () => window.removeEventListener('pageshow', onPageShow);
  }, []);

  async function handleSignOut() {
    setSigningOut(true);
    // No safety timeout: the loader stays up until /login replaces this page,
    // however long logout and /login take, so the old page never flashes.
    show({ untilUnload: true });
    let ok = false;
    try {
      ok = (await fetch('/api/auth/logout', { method: 'POST' })).ok;
    } catch {
      ok = false;
    }
    if (ok) {
      // Full page load so client caches (router, SWR) are dropped too.
      hardNavigate('/login');
      return;
    }
    // The session is still active: stay here and say so.
    hide();
    setSigningOut(false);
    toast.error('Sign out failed');
  }

  return (
    <button
      type="button"
      onClick={() => void handleSignOut()}
      disabled={signingOut}
      aria-label={collapsed ? 'Sign out' : undefined}
      title={collapsed ? 'Sign out' : undefined}
      className={cn(
        'inline-flex w-full items-center gap-2.5 rounded-md p-2 text-sm text-fg-muted hover:bg-surface-2 hover:text-fg disabled:opacity-60',
        'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus motion-safe:transition-colors motion-safe:duration-150',
        collapsed && 'justify-center',
      )}
    >
      {signingOut
        ? <Spinner className="h-4 w-4" />
        : <svg {...iconProps}><path d="M8 4H4v12h4M13 14l4-4-4-4M17 10H7" /></svg>}
      {!collapsed && <span>{signingOut ? 'Signing out…' : 'Sign out'}</span>}
    </button>
  );
}

function SidebarFooter({ collapsed, showStatus }: { collapsed: boolean; showStatus: boolean }) {
  return (
    <div className="mt-auto flex flex-col gap-3">
      {showStatus && <SystemStatusStrip variant={collapsed ? 'rail' : 'sidebar'} />}
      <div className="flex flex-col gap-0.5 border-t border-line pt-3">
        <PaletteButton collapsed={collapsed} />
        <ThemeToggle showLabel={!collapsed} className={cn('w-full', collapsed && 'justify-center')} />
        <SignOutButton collapsed={collapsed} />
      </div>
    </div>
  );
}

const iconButton =
  'flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg ' +
  'focus:outline-none focus-visible:ring-2 focus-visible:ring-focus motion-safe:transition-colors motion-safe:duration-150';

function NavDrawer({ open, onClose, returnFocus }: { open: boolean; onClose: () => void; returnFocus: () => HTMLElement | null }) {
  const ref = useRef<HTMLDivElement>(null);
  useDialogFocus({ open, containerRef: ref, onEscape: onClose, returnFocus });

  return (
    <div className="lg:hidden">
      <div
        aria-hidden="true"
        data-drawer-backdrop=""
        data-open={open || undefined}
        onClick={onClose}
        className={cn(
          'fixed inset-0 z-40 bg-black/50 motion-safe:transition-opacity motion-safe:duration-200',
          open ? 'opacity-100' : 'pointer-events-none opacity-0',
        )}
      />
      <div
        ref={ref}
        id="nav-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="Navigation"
        tabIndex={-1}
        inert={!open}
        className={cn(
          'fixed left-0 top-0 z-50 flex h-full w-72 max-w-[85vw] flex-col border-r border-line bg-sidebar px-3 py-5 focus:outline-none',
          'motion-safe:transition-transform motion-safe:duration-[250ms] motion-safe:ease-out',
          open ? 'translate-x-0' : '-translate-x-full',
        )}
      >
        <div className="mb-6 flex items-center justify-between px-2">
          <Wordmark className="text-base" />
          <button type="button" onClick={onClose} aria-label="Close navigation" className={iconButton}>
            <svg width="13" height="13" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M1 1l12 12M13 1L1 13" />
            </svg>
          </button>
        </div>
        <NavLinks collapsed={false} onNavigate={onClose} />
        {/* Breakers stay in the top bar on narrow screens, so they're not repeated here. */}
        <SidebarFooter collapsed={false} showStatus={false} />
      </div>
    </div>
  );
}

export function Sidebar() {
  const [collapsed, setCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const menuRef = useRef<HTMLButtonElement>(null);
  const routePath = usePathname();
  // Any route change (nav link, command palette) closes the narrow-screen drawer.
  useEffect(() => { setDrawerOpen(false); }, [routePath]);

  // Read after mount so server and client render the same markup first.
  useEffect(() => {
    setCollapsed(window.localStorage.getItem(COLLAPSED_KEY) === '1');
  }, []);

  function toggleCollapsed() {
    setCollapsed(c => {
      window.localStorage.setItem(COLLAPSED_KEY, c ? '0' : '1');
      return !c;
    });
  }

  return (
    <>
      {/* Wide screens: fixed sidebar, collapsible to an icon rail. */}
      <aside
        id="app-sidebar"
        aria-label="Sidebar"
        className={cn(
          'sticky top-0 hidden h-screen shrink-0 flex-col border-r border-line bg-sidebar py-5 lg:flex',
          'motion-safe:transition-[width] motion-safe:duration-200',
          collapsed ? 'w-16 px-2' : 'w-60 px-3',
        )}
      >
        <div className={cn('mb-7 flex items-center gap-2', collapsed ? 'flex-col' : 'justify-between px-2')}>
          <Wordmark short={collapsed} className="text-base" />
          <button
            type="button"
            onClick={toggleCollapsed}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
            aria-controls="app-sidebar"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className={iconButton}
          >
            <svg {...iconProps} className={cn(collapsed && 'rotate-180')}><path d="M12 5l-5 5 5 5" /></svg>
          </button>
        </div>
        <NavLinks collapsed={collapsed} />
        <SidebarFooter collapsed={collapsed} showStatus />
      </aside>

      {/* Narrow screens: top bar with a menu button; breakers stay visible under it. */}
      <div className="sticky top-0 z-30 lg:hidden">
        <div className="flex h-14 items-center gap-3 border-b border-line bg-sidebar px-4">
          <button
            ref={menuRef}
            type="button"
            onClick={() => setDrawerOpen(true)}
            aria-label="Open navigation"
            aria-expanded={drawerOpen}
            aria-controls="nav-drawer"
            className={iconButton}
          >
            <svg {...iconProps}><path d="M3 5h14M3 10h14M3 15h14" /></svg>
          </button>
          <Wordmark className="text-base" />
        </div>
        <SystemStatusStrip variant="bar" />
      </div>
      <NavDrawer open={drawerOpen} onClose={() => setDrawerOpen(false)} returnFocus={() => menuRef.current} />
    </>
  );
}
