import type { Request, Response, NextFunction } from 'express';

const IP_BUCKET_MAX_ENTRIES = 10_000;
const IP_BUCKET_IDLE_TTL_MS = 10 * 60 * 1000; // 10 min
const IP_BUCKET_SWEEP_INTERVAL_MS = 60_000;    // 1 min

interface BucketEntry {
  tokens: number;
  lastAccessMs: number;
}

export interface IpAuthBucketConfig {
  burst: number;
  perMinute: number;
}

export interface IpAuthBucket {
  middleware: (req: Request, res: Response, next: NextFunction) => void;
  size: () => number;
  stop: () => void;
}

export function createIpAuthBucket(config: IpAuthBucketConfig): IpAuthBucket {
  const buckets = new Map<string, BucketEntry>();

  function evictExpired(): void {
    const now = Date.now();
    for (const [ip, entry] of buckets) {
      if (now - entry.lastAccessMs > IP_BUCKET_IDLE_TTL_MS) {
        buckets.delete(ip);
      }
    }
  }

  function evictOldest(): void {
    let oldestKey = '';
    let oldestTime = Infinity;
    for (const [ip, entry] of buckets) {
      if (entry.lastAccessMs < oldestTime) {
        oldestTime = entry.lastAccessMs;
        oldestKey = ip;
      }
    }
    if (oldestKey) buckets.delete(oldestKey);
  }

  function getOrCreate(ip: string): BucketEntry {
    const now = Date.now();
    evictExpired();

    let entry = buckets.get(ip);
    if (!entry) {
      if (buckets.size >= IP_BUCKET_MAX_ENTRIES) evictOldest();
      entry = { tokens: config.burst, lastAccessMs: now };
      buckets.set(ip, entry);
    } else {
      const elapsedSec = (now - entry.lastAccessMs) / 1000;
      const refill = elapsedSec * (config.perMinute / 60);
      entry.tokens = Math.min(config.burst, entry.tokens + refill);
      entry.lastAccessMs = now;
    }
    return entry;
  }

  const timer = setInterval(evictExpired, IP_BUCKET_SWEEP_INTERVAL_MS);
  if (timer.unref) timer.unref();

  const middleware = (req: Request, res: Response, next: NextFunction): void => {
    const ip = req.ip ?? '0.0.0.0';
    const entry = getOrCreate(ip);

    if (entry.tokens < 1) {
      res.status(429).json({ error: 'AUTH_RATE_LIMITED' });
      return;
    }

    res.on('finish', () => {
      if (res.statusCode === 401) {
        const e = buckets.get(ip);
        if (e) e.tokens = Math.max(0, e.tokens - 1);
      }
    });

    next();
  };

  return {
    middleware,
    size: () => buckets.size,
    stop: () => clearInterval(timer),
  };
}
