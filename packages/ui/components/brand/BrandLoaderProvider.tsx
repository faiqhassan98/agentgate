'use client';

import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';
import { useTheme } from 'next-themes';
import { BrandLoader } from './BrandLoader';

export interface ShowOptions {
  /**
   * Keep the loader up until the document is replaced by a full page load
   * (sign-out). No safety timeout: hiding early would flash the old page.
   * The caller must hide() itself if it ends up not navigating.
   */
  untilUnload?: boolean;
}

interface BrandLoaderCtx {
  show: (opts?: ShowOptions) => void;
  hide: () => void;
}

const Ctx = createContext<BrandLoaderCtx>({ show: () => {}, hide: () => {} });

export function useBrandLoader() {
  return useContext(Ctx);
}

/** Shortest time a show()n loader stays up, so a fast page change doesn't flicker. */
export const LOADER_MIN_VISIBLE_MS = 300;
/** Safety net for page changes: a show()n loader goes away even if navigation never lands. Not used with untilUnload. */
export const LOADER_MAX_VISIBLE_MS = 8000;

export function BrandLoaderProvider({ children }: { children: React.ReactNode }) {
  const { resolvedTheme } = useTheme();
  const pathname = usePathname();
  const [visible, setVisible] = useState(true); // starts opaque for initial-load
  const startRef = useRef(Date.now());
  const initialTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const shownAtRef = useRef(0);
  const hideTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const maxTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const prevPathRef = useRef(pathname);

  // Initial-load: 900ms minimum from resolvedTheme resolution, then hide
  useEffect(() => {
    if (!resolvedTheme) return;
    const elapsed = Date.now() - startRef.current;
    const remaining = Math.max(0, 900 - elapsed);
    initialTimerRef.current = setTimeout(() => setVisible(false), remaining);
    return () => {
      if (initialTimerRef.current) clearTimeout(initialTimerRef.current);
    };
  }, [resolvedTheme]);

  const clearTimers = () => {
    if (hideTimerRef.current) { clearTimeout(hideTimerRef.current); hideTimerRef.current = null; }
    if (maxTimerRef.current) { clearTimeout(maxTimerRef.current); maxTimerRef.current = null; }
  };

  const hide = useCallback(() => {
    if (hideTimerRef.current) return;
    const wait = Math.max(0, LOADER_MIN_VISIBLE_MS - (Date.now() - shownAtRef.current));
    hideTimerRef.current = setTimeout(() => {
      clearTimers();
      setVisible(false);
    }, wait);
  }, []);

  // show(): sets visible, cancels initial-load timer so it can't race with caller's hide()
  const show = useCallback((opts?: ShowOptions) => {
    if (initialTimerRef.current) {
      clearTimeout(initialTimerRef.current);
      initialTimerRef.current = null;
    }
    clearTimers();
    shownAtRef.current = Date.now();
    if (!opts?.untilUnload) {
      maxTimerRef.current = setTimeout(() => { clearTimers(); setVisible(false); }, LOADER_MAX_VISIBLE_MS);
    }
    setVisible(true);
  }, []);

  // Back/forward cache: the browser can restore this page exactly as it was
  // left, loader up included (e.g. Back after signing out). Take it down.
  useEffect(() => {
    const onPageShow = (e: PageTransitionEvent) => {
      if (!e.persisted) return;
      clearTimers();
      if (initialTimerRef.current) { clearTimeout(initialTimerRef.current); initialTimerRef.current = null; }
      setVisible(false);
    };
    window.addEventListener('pageshow', onPageShow);
    return () => window.removeEventListener('pageshow', onPageShow);
  }, []);

  // Any completed route change hides the loader, including when the new page
  // rendered an error boundary: the layout (and this provider) stays mounted.
  useEffect(() => {
    if (prevPathRef.current === pathname) return;
    prevPathRef.current = pathname;
    hide();
  }, [pathname, hide]);

  useEffect(() => () => {
    clearTimers();
    if (initialTimerRef.current) clearTimeout(initialTimerRef.current);
  }, []);

  return (
    <Ctx.Provider value={{ show, hide }}>
      <BrandLoader visible={visible} />
      {children}
    </Ctx.Provider>
  );
}
