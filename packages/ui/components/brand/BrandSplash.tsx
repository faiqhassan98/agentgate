'use client';

import { useEffect, useRef, useState } from 'react';
import { useTheme } from 'next-themes';
import { BrandLoader } from './BrandLoader';

export function BrandSplash() {
  const { resolvedTheme } = useTheme();
  const [visible, setVisible] = useState(true);
  const startRef = useRef(Date.now());

  useEffect(() => {
    if (!resolvedTheme) return;
    const elapsed = Date.now() - startRef.current;
    const remaining = Math.max(0, 900 - elapsed);
    const t = setTimeout(() => setVisible(false), remaining);
    return () => clearTimeout(t);
  }, [resolvedTheme]);

  return <BrandLoader visible={visible} />;
}
