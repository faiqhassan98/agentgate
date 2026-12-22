'use client';

import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useTheme } from 'next-themes';
import { BrandLoader } from './BrandLoader';

interface BrandLoaderCtx {
  show: (minHoldMs?: number) => void;
  hide: () => void;
}

const Ctx = createContext<BrandLoaderCtx>({ show: () => {}, hide: () => {} });

export function useBrandLoader() {
  return useContext(Ctx);
}

export function BrandLoaderProvider({ children }: { children: React.ReactNode }) {
  const { resolvedTheme } = useTheme();
  const [visible, setVisible] = useState(true); // starts opaque for initial-load
  const startRef = useRef(Date.now());
  const initialTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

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

  // show(): sets visible, cancels initial-load timer so it can't race with caller's hide()
  // minHoldMs is advisory — callers use it to know when to navigate + call hide()
  // No auto-hide timer here; hiding is always explicit via hide()
  const show = useCallback((_minHoldMs?: number) => {
    if (initialTimerRef.current) {
      clearTimeout(initialTimerRef.current);
      initialTimerRef.current = null;
    }
    setVisible(true);
  }, []);

  const hide = useCallback(() => setVisible(false), []);

  return (
    <Ctx.Provider value={{ show, hide }}>
      <BrandLoader visible={visible} />
      {children}
    </Ctx.Provider>
  );
}
