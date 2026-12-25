import { useState, useEffect, useRef } from 'react';

export interface TTLState {
  remainingMs: number;
  expired: boolean;
}

export interface PollSnapshot {
  ttlExpiresAt: string;
  fetchStart: number;
  serverDateHeader: string | null;
  clientReceiveTime: number;
}

export function computeDrift(snap: PollSnapshot): number {
  if (!snap.serverDateHeader) return 0;
  const serverNow = new Date(snap.serverDateHeader).getTime();
  if (isNaN(serverNow)) return 0;
  const midpoint = (snap.fetchStart + snap.clientReceiveTime) / 2;
  return serverNow - midpoint;
}

export function useTTL(snapshot: PollSnapshot | null): TTLState {
  const driftRef = useRef<number>(0);
  // First value computed the same way as each tick, so a live TTL never reads
  // as 0 ("expired") for the frame before the first tick.
  const [remainingMs, setRemainingMs] = useState(() => snapshot
    ? Math.max(0, new Date(snapshot.ttlExpiresAt).getTime() - (Date.now() + computeDrift(snapshot)))
    : 0);

  useEffect(() => {
    if (snapshot) {
      driftRef.current = computeDrift(snapshot);
    }
  }, [snapshot]);

  useEffect(() => {
    if (!snapshot) return;

    const expiresAt = new Date(snapshot.ttlExpiresAt).getTime();

    const tick = () => {
      const correctedNow = Date.now() + driftRef.current;
      const remaining = Math.max(0, expiresAt - correctedNow);
      setRemainingMs(remaining);
    };

    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [snapshot]);

  return { remainingMs, expired: remainingMs === 0 };
}
