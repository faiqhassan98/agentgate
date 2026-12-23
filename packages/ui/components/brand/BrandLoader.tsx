'use client';

import { useEffect, useRef, useState } from 'react';

interface Props {
  visible: boolean;
}

export function BrandLoader({ visible }: Props) {
  const [inDom, setInDom] = useState(visible);
  // Start at 1 when initially visible — no first-frame flash
  const [opacity, setOpacity] = useState(() => visible ? 1 : 0);
  // True only when mounted with visible=true; lets us skip the RAF on the
  // very first effect run so we don't trigger a needless 0→1 transition
  const isFirstMount = useRef(visible);

  useEffect(() => {
    if (visible) {
      setInDom(true);
      if (isFirstMount.current) {
        isFirstMount.current = false;
        return; // already opaque from initializer
      }
      // Later show() call: fade in from 0
      const raf = requestAnimationFrame(() => setOpacity(1));
      return () => cancelAnimationFrame(raf);
    } else {
      isFirstMount.current = false;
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
