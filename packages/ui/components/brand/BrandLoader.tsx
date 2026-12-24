'use client';

import { useEffect, useRef, useState } from 'react';
import { Wordmark } from './Wordmark';

interface Props {
  visible: boolean;
}

/**
 * Full-screen brand loader (first load, sign in/out, page changes only).
 * Shows the animated GIF on its own #0e0e10 background in both themes.
 * Under prefers-reduced-motion: only the static PACTRA wordmark, no fade.
 */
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
      data-brand-loader={visible ? 'visible' : 'hidden'}
      style={{ opacity, background: '#0e0e10' }}
      // `dark` so the reduced-motion wordmark uses the dark-theme gradient on
      // the GIF's fixed dark background, whichever theme is active.
      className="dark pointer-events-none fixed inset-0 z-[9999] flex items-center justify-center motion-safe:transition-opacity motion-safe:duration-[450ms]"
    >
      {/* eslint-disable-next-line @next/next/no-img-element -- animated GIF, served as is */}
      <img src="/pactra-loader.gif" alt="" width="250" height="125" data-loader-gif className="motion-reduce:hidden" />
      <Wordmark className="hidden text-[22px] motion-reduce:inline" />
    </div>
  );
}
