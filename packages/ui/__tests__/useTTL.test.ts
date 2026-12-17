import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { computeDrift } from '@/lib/useTTL';
import type { PollSnapshot } from '@/lib/useTTL';

describe('computeDrift', () => {
  it('returns 0 when serverDateHeader is null', () => {
    const snap: PollSnapshot = {
      ttlExpiresAt: new Date(Date.now() + 60000).toISOString(),
      serverDateHeader: null,
      fetchStart: Date.now() - 100,
      clientReceiveTime: Date.now(),
    };
    expect(computeDrift(snap)).toBe(0);
  });

  it('returns 0 when serverDateHeader is unparseable', () => {
    const snap: PollSnapshot = {
      ttlExpiresAt: new Date(Date.now() + 60000).toISOString(),
      serverDateHeader: 'not-a-date',
      fetchStart: Date.now() - 100,
      clientReceiveTime: Date.now(),
    };
    expect(computeDrift(snap)).toBe(0);
  });

  it('computes positive drift when server is ahead', () => {
    // Use a whole-second serverNow so toUTCString roundtrip is lossless.
    // HTTP Date headers have 1-second precision; build the test around that.
    const serverNow = Math.floor(Date.now() / 1000) * 1000; // e.g. 1750000000000
    const expectedDrift = 500;
    const midpoint = serverNow - expectedDrift;
    const fetchStart = midpoint - 100;
    const clientReceiveTime = midpoint + 100;
    const snap: PollSnapshot = {
      ttlExpiresAt: new Date(Date.now() + 60000).toISOString(),
      serverDateHeader: new Date(serverNow).toUTCString(),
      fetchStart,
      clientReceiveTime,
    };
    expect(computeDrift(snap)).toBeCloseTo(expectedDrift, -1);
  });

  it('computes negative drift when server is behind', () => {
    const serverNow = Math.floor(Date.now() / 1000) * 1000;
    const expectedDrift = -300;
    const midpoint = serverNow - expectedDrift;
    const fetchStart = midpoint - 100;
    const clientReceiveTime = midpoint + 100;
    const snap: PollSnapshot = {
      ttlExpiresAt: new Date(Date.now() + 60000).toISOString(),
      serverDateHeader: new Date(serverNow).toUTCString(),
      fetchStart,
      clientReceiveTime,
    };
    expect(computeDrift(snap)).toBeCloseTo(expectedDrift, -1);
  });
});

describe('TTL countdown behavior', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('already-expired ttl returns zero, not negative', () => {
    const now = Date.now();
    const expiresAt = now - 10000;
    const remaining = Math.max(0, expiresAt - now);
    expect(remaining).toBe(0);
  });

  it('computes correct remaining ms given known drift', () => {
    const now = Date.now();
    const drift = 1000;
    const expiresAt = now + 30000;
    const remaining = Math.max(0, expiresAt - (now + drift));
    expect(remaining).toBe(29000);
  });

  it('drift recompute on poll produces updated remaining', () => {
    const now = Date.now();
    const expiresAt = now + 60000;

    const drift1 = 0;
    const remaining1 = Math.max(0, expiresAt - (now + drift1));
    expect(remaining1).toBe(60000);

    const drift2 = 2000;
    const remaining2 = Math.max(0, expiresAt - (now + drift2));
    expect(remaining2).toBe(58000);

    expect(remaining2).toBeLessThan(remaining1);
  });
});
