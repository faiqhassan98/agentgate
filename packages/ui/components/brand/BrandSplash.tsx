'use client';

import { useEffect, useRef, useState } from 'react';
import { useTheme } from 'next-themes';

export function BrandSplash() {
  const { resolvedTheme } = useTheme();
  const [visible, setVisible] = useState(true);
  const [inDom, setInDom] = useState(true);
  const startRef = useRef(Date.now());

  useEffect(() => {
    if (!resolvedTheme) return;
    const elapsed = Date.now() - startRef.current;
    const remaining = Math.max(0, 500 - elapsed);
    const fadeTimer = setTimeout(() => {
      setVisible(false);
      setTimeout(() => setInDom(false), 220);
    }, remaining);
    return () => clearTimeout(fadeTimer);
  }, [resolvedTheme]);

  if (!inDom) return null;

  return (
    <div
      aria-hidden="true"
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 9999,
        background: '#0e0e10',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        opacity: visible ? 1 : 0,
        transition: 'opacity 200ms ease-out',
        pointerEvents: 'none',
      }}
    >
      <img src="/pactra-loader.gif" alt="" width="250" height="125" />
    </div>
  );
}
