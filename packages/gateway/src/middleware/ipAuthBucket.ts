import type { Request } from 'express';
import { performance } from 'node:perf_hooks';

const IP_BUCKET_MAX_ENTRIES = 10_000;
const IP_BUCKET_IDLE_TTL_MS = 10 * 60 * 1000; // 10 min

export interface AuthFailureGate {
  onAuthFailure(req: Request): { limited: boolean; retryAfterSec: number };
  /**
   * Checks whether the IP is already rate-limited WITHOUT consuming a token.
   * Used to skip the DB identity lookup when the IP is already over its limit.
   */
  peekLimit(req: Request): { limited: boolean; retryAfterSec: number };
}

export interface IpAuthBucketConfig {
  burst: number;
  perMinute: number;
  /** Injectable clock (default: performance.now). For tests only. */
  now?: () => number;
}

export interface IpAuthBucket {
  gate: AuthFailureGate;
  size: () => number;
  stop: () => void;
}

interface BucketEntry {
  tokens: number;
  lastAccessMs: number; // performance.now() value
}

export function createIpAuthBucket(config: IpAuthBucketConfig): IpAuthBucket {
  const nowFn = config.now ?? (() => performance.now());

  // Map insertion order = LRU: delete+set on access keeps newest at the back,
  // oldest at the front for O(1) eviction.
  const buckets = new Map<string, BucketEntry>();

  function evictExpiredSingle(ip: string, entry: BucketEntry, now: number): void {
    if (now - entry.lastAccessMs > IP_BUCKET_IDLE_TTL_MS) {
      buckets.delete(ip);
    }
  }

  function evictAllExpired(now: number): void {
    for (const [ip, entry] of buckets) {
      evictExpiredSingle(ip, entry, now);
    }
  }

  function getOrCreate(ip: string): BucketEntry {
    const now = nowFn();
    const existing = buckets.get(ip);

    if (existing) {
      // Lazy TTL check for the accessed entry
      if (now - existing.lastAccessMs > IP_BUCKET_IDLE_TTL_MS) {
        buckets.delete(ip);
        // Fall through to create a fresh entry
      } else {
        // Move to back (LRU update): remove then re-insert preserves insertion order
        buckets.delete(ip);
        const elapsedSec = (now - existing.lastAccessMs) / 1000;
        const refill = elapsedSec * (config.perMinute / 60);
        existing.tokens = Math.min(config.burst, existing.tokens + refill);
        existing.lastAccessMs = now;
        buckets.set(ip, existing);
        return existing;
      }
    }

    if (buckets.size >= IP_BUCKET_MAX_ENTRIES) {
      // Evict oldest (front of Map)
      const oldestKey = buckets.keys().next().value;
      if (oldestKey !== undefined) buckets.delete(oldestKey);
    }

    const entry: BucketEntry = { tokens: config.burst, lastAccessMs: now };
    buckets.set(ip, entry);
    return entry;
  }

  const timer = setInterval(() => evictAllExpired(nowFn()), 60_000);
  if (timer.unref) timer.unref();

  const gate: AuthFailureGate = {
    onAuthFailure(req: Request): { limited: boolean; retryAfterSec: number } {
      const ip = req.ip ?? '0.0.0.0';
      const entry = getOrCreate(ip);

      if (entry.tokens < 1) {
        const retryAfterSec = Math.ceil(60 / config.perMinute);
        return { limited: true, retryAfterSec };
      }

      entry.tokens -= 1;
      return { limited: false, retryAfterSec: 0 };
    },

    peekLimit(req: Request): { limited: boolean; retryAfterSec: number } {
      const ip = req.ip ?? '0.0.0.0';
      const now = nowFn();
      const existing = buckets.get(ip);
      if (!existing) return { limited: false, retryAfterSec: 0 };
      if (now - existing.lastAccessMs > IP_BUCKET_IDLE_TTL_MS) return { limited: false, retryAfterSec: 0 };
      // Apply elapsed-time refill read-only (do NOT mutate entry — no consumption, no lastAccessMs change).
      const elapsedSec = (now - existing.lastAccessMs) / 1000;
      const refilled = Math.min(config.burst, existing.tokens + elapsedSec * (config.perMinute / 60));
      if (refilled < 1) {
        return { limited: true, retryAfterSec: Math.ceil(60 / config.perMinute) };
      }
      return { limited: false, retryAfterSec: 0 };
    },
  };

  return {
    gate,
    size: () => buckets.size,
    stop: () => clearInterval(timer),
  };
}
