'use client';

import { useEffect, useState } from 'react';

interface Props {
  visible: boolean;
}

export function BrandLoader({ visible }: Props) {
  const [inDom, setInDom] = useState(visible);
  const [opacity, setOpacity] = useState(0);

  useEffect(() => {
    if (visible) {
      setInDom(true);
      // RAF defers opacity set to after first paint so the CSS transition has
      // something to animate from (opacity 0 → 1 = fade-in)
      const raf = requestAnimationFrame(() => setOpacity(1));
      return () => cancelAnimationFrame(raf);
    } else {
      setOpacity(0);
      const t = setTimeout(() => setInDom(false), 460);
      return () => clearTimeout(t);
    }
  }, [visible]);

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
        opacity,
        transition: 'opacity 450ms cubic-bezier(0.4, 0, 0.2, 1)',
        pointerEvents: 'none',
      }}
    >
      <img src="/pactra-loader.gif" alt="" width="250" height="125" />
    </div>
  );
}
