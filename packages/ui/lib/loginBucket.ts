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

/**
 * Extracts the client IP from a request.
 *
 * NOTE: x-forwarded-for is client-controllable and only meaningful behind a
 * trusted reverse proxy. This is a reasonable mitigation for this project's
 * scope, not a real production IP-trust mechanism.
 */
export function extractIp(headers: { get(name: string): string | null }): string {
  const xff = headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0]!.trim();
  return '0.0.0.0';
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
