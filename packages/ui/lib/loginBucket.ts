const WINDOW_MS = 5 * 60 * 1000; // 5-minute sliding window
const MAX_FAILURES = 10;          // lock out after 10 failures within the window
const LOCKOUT_MS = 5 * 60 * 1000; // locked out for 5 minutes once exhausted

interface BucketEntry {
  failures: number;
  windowStart: number;
}

// Module-level Map: resets on process restart.
// Not shared across multiple UI instances — this is a reasonable single-process mitigation,
// not a production-grade distributed rate limiter.
const buckets = new Map<string, BucketEntry>();

// Evict entries older than 2× the window to bound memory on idle servers.
setInterval(() => {
  const cutoff = Date.now() - WINDOW_MS * 2;
  for (const [ip, entry] of buckets) {
    if (entry.windowStart < cutoff) buckets.delete(ip);
  }
}, 60_000).unref?.();

/** The bucket every login attempt shares when no proxy is trusted. */
export const SHARED_LOGIN_BUCKET = 'shared';

/** Highest accepted UI_TRUST_PROXY_HOPS; anything else counts as 0. */
const MAX_PROXY_HOPS = 10;

/**
 * UI_TRUST_PROXY_HOPS: how many reverse proxies in front of the UI append to
 * X-Forwarded-For and can be trusted. Default 0. Anything that isn't a whole
 * number from 0 to 10 counts as 0, so a typo fails safe (shared bucket).
 */
export function trustProxyHops(): number {
  const raw = (process.env.UI_TRUST_PROXY_HOPS ?? '').trim();
  if (!/^[0-9]{1,2}$/.test(raw)) return 0;
  const n = Number(raw);
  return n <= MAX_PROXY_HOPS ? n : 0;
}

/**
 * The key for the login rate-limit bucket.
 *
 * X-Forwarded-For is written by the client unless a proxy we trust rewrites
 * it, so by default it is ignored and every attempt shares one bucket: a
 * client can't dodge the lockout by sending a new address each time. The
 * trade-off: wrong guesses from anyone also lock out the real approver for
 * LOCKOUT_MS (5 minutes).
 *
 * With UI_TRUST_PROXY_HOPS=n (n trusted proxies, each appending the address it
 * saw), the address n places from the right is used: the one the outermost
 * trusted proxy saw. Entries further left are the client's own claims and are
 * never used. A missing or too-short header, or an empty entry there, falls
 * back to the shared bucket.
 */
export function extractIp(headers: { get(name: string): string | null }, hops: number = trustProxyHops()): string {
  if (hops <= 0) return SHARED_LOGIN_BUCKET;
  const xff = headers.get('x-forwarded-for');
  if (!xff) return SHARED_LOGIN_BUCKET;
  const entries = xff.split(',');
  if (entries.length < hops) return SHARED_LOGIN_BUCKET;
  const ip = entries[entries.length - hops]!.trim();
  return ip.length > 0 ? ip : SHARED_LOGIN_BUCKET;
}

/** Returns whether the IP is currently rate-limited (true = reject before credential check). */
export function checkLoginRateLimit(ip: string): { limited: boolean; retryAfterSec: number } {
  const now = Date.now();
  const entry = buckets.get(ip);

  if (!entry || now - entry.windowStart >= WINDOW_MS) {
    // No entry or expired window — fresh bucket, not limited.
    return { limited: false, retryAfterSec: 0 };
  }

  if (entry.failures >= MAX_FAILURES) {
    const retryAfterSec = Math.ceil((entry.windowStart + LOCKOUT_MS - now) / 1000);
    return { limited: true, retryAfterSec: Math.max(1, retryAfterSec) };
  }

  return { limited: false, retryAfterSec: 0 };
}

/** Records a failed login attempt for the given IP. */
export function recordLoginFailure(ip: string): void {
  const now = Date.now();
  const entry = buckets.get(ip);

  if (!entry || now - entry.windowStart >= WINDOW_MS) {
    buckets.set(ip, { failures: 1, windowStart: now });
  } else {
    entry.failures += 1;
  }
}

/** Clears the bucket for an IP (called on successful login). */
export function clearLoginBucket(ip: string): void {
  buckets.delete(ip);
}
