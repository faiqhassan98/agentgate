import { performance } from 'node:perf_hooks';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { ReasonCode } from '../errors/codes';

export interface ThrottleOptions {
  /** Max concurrent in-flight requests per actor. */
  maxInFlightPerActor: number;
  /** Token bucket capacity per actor (default 20). */
  bucketCapacity?: number;
  /** Token bucket refill rate in tokens per second (default 10). */
  bucketRefillPerSec?: number;
}

interface Bucket { tokens: number; lastMs: number; }

/**
 * Post-authentication middleware that applies two per-actor limits:
 *
 * 1. In-flight counter: if the actor already has maxInFlightPerActor requests
 *    in progress, the new request is rejected with 429.  The counter is
 *    decremented on the response 'close' event so it cannot leak on aborted
 *    connections.
 *
 * 2. Token bucket: limits the sustained request rate.  Tokens refill at
 *    bucketRefillPerSec; a bucket starts full and costs one token per request.
 *
 * Both limits are per-actor, so an agent being throttled never affects the
 * approver.  Limits are per-process; DB caps remain the global truth.
 *
 * Returns 429 RATE_LIMITED with Retry-After on either limit.
 */
export function createActorThrottle(opts: ThrottleOptions): RequestHandler {
  const {
    maxInFlightPerActor,
    bucketCapacity = 20,
    bucketRefillPerSec = 10,
  } = opts;

  const inFlight = new Map<string, number>();
  const buckets  = new Map<string, Bucket>();

  function tryConsumeBucket(actorId: string): { ok: true } | { ok: false; retryAfterSec: number } {
    const now = performance.now();
    let b = buckets.get(actorId);
    if (!b) {
      b = { tokens: bucketCapacity, lastMs: now };
      buckets.set(actorId, b);
    }
    b.tokens = Math.min(bucketCapacity, b.tokens + ((now - b.lastMs) / 1000) * bucketRefillPerSec);
    b.lastMs = now;
    if (b.tokens >= 1) { b.tokens -= 1; return { ok: true }; }
    return { ok: false, retryAfterSec: Math.ceil((1 - b.tokens) / bucketRefillPerSec) };
  }

  return (req: Request, res: Response, next: NextFunction): void => {
    const actorId = req.identity.actorId;

    const current = inFlight.get(actorId) ?? 0;
    if (current >= maxInFlightPerActor) {
      res.status(429).set('Retry-After', '1').json({ error: ReasonCode.RATE_LIMITED });
      return;
    }

    const bucket = tryConsumeBucket(actorId);
    if (!bucket.ok) {
      res.status(429)
        .set('Retry-After', String(bucket.retryAfterSec))
        .json({ error: ReasonCode.RATE_LIMITED });
      return;
    }

    inFlight.set(actorId, current + 1);
    res.on('close', () => {
      inFlight.set(actorId, Math.max(0, (inFlight.get(actorId) ?? 1) - 1));
    });

    next();
  };
}
