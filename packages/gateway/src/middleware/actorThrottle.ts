import { performance } from 'node:perf_hooks';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { ReasonCode } from '../errors/codes';

const ACTOR_MAP_MAX_DEFAULT = 10_000;
const ACTOR_IDLE_TTL_MS     = 10 * 60 * 1000; // 10 min

export interface ThrottleOptions {
  /** Max concurrent in-flight requests per actor. */
  maxInFlightPerActor: number;
  /** Token bucket capacity per actor (default 20). */
  bucketCapacity?: number;
  /** Token bucket refill rate in tokens per second (default 10). */
  bucketRefillPerSec?: number;
  /** Maximum number of tracked actors in the LRU map (default 10,000). Fails closed when reached. */
  maxEntries?: number;
}

export interface ActorThrottle {
  handler: RequestHandler;
  /** Number of tracked actors in the LRU maps. */
  size: () => number;
  /** Stop the idle-eviction timer. */
  stop: () => void;
}

interface ActorEntry {
  inFlight: number;
  bucketTokens: number;
  bucketLastMs: number;
  lastAccessMs: number;
}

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
 * Both limits are per-actor so an agent being throttled never affects the
 * approver.  Limits are per-process; DB caps remain the global truth.
 *
 * The actor map is bounded at ACTOR_MAP_MAX entries.  When the cap is
 * reached and nothing is evictable (all actors are in-flight or recently
 * active), the new request FAILS CLOSED with 429 — the map never grows
 * beyond the cap and throttling is never silently skipped.
 *
 * Returns 429 RATE_LIMITED with Retry-After on any limit or cap.
 */
export function createActorThrottle(opts: ThrottleOptions): ActorThrottle {
  const {
    maxInFlightPerActor,
    bucketCapacity = 20,
    bucketRefillPerSec = 10,
    maxEntries = ACTOR_MAP_MAX_DEFAULT,
  } = opts;

  // Map insertion order = LRU: delete+set on access keeps newest at the back.
  const actors = new Map<string, ActorEntry>();

  function evictAllExpired(now: number): void {
    for (const [id, entry] of actors) {
      if (entry.inFlight === 0 && now - entry.lastAccessMs > ACTOR_IDLE_TTL_MS) {
        actors.delete(id);
      }
    }
  }

  function getOrCreate(actorId: string): ActorEntry | null {
    const now = performance.now();
    const existing = actors.get(actorId);
    if (existing) {
      // LRU: remove + re-insert
      actors.delete(actorId);
      existing.lastAccessMs = now;
      actors.set(actorId, existing);
      return existing;
    }

    if (actors.size >= maxEntries) {
      // Try to evict the oldest idle entry.
      for (const [id, entry] of actors) {
        if (entry.inFlight === 0) {
          actors.delete(id);
          break;
        }
      }
      // If nothing was evictable, fail closed.
      if (actors.size >= maxEntries) return null;
    }

    const entry: ActorEntry = {
      inFlight: 0,
      bucketTokens: bucketCapacity,
      bucketLastMs: now,
      lastAccessMs: now,
    };
    actors.set(actorId, entry);
    return entry;
  }

  const timer = setInterval(() => evictAllExpired(performance.now()), 60_000);
  if (timer.unref) timer.unref();

  const handler = (req: Request, res: Response, next: NextFunction): void => {
    const actorId = req.identity.actorId;
    const now = performance.now();

    const entry = getOrCreate(actorId);
    if (!entry) {
      // Cap reached and nothing evictable — fail closed.
      res.status(429).set('Retry-After', '1').json({ error: ReasonCode.RATE_LIMITED });
      return;
    }

    if (entry.inFlight >= maxInFlightPerActor) {
      res.status(429).set('Retry-After', '1').json({ error: ReasonCode.RATE_LIMITED });
      return;
    }

    // Token bucket refill + consume
    entry.bucketTokens = Math.min(
      bucketCapacity,
      entry.bucketTokens + ((now - entry.bucketLastMs) / 1000) * bucketRefillPerSec,
    );
    entry.bucketLastMs = now;

    if (entry.bucketTokens < 1) {
      const retryAfterSec = Math.ceil((1 - entry.bucketTokens) / bucketRefillPerSec);
      res.status(429).set('Retry-After', String(retryAfterSec)).json({ error: ReasonCode.RATE_LIMITED });
      return;
    }
    entry.bucketTokens -= 1;

    entry.inFlight += 1;
    res.on('close', () => {
      if (entry.inFlight > 0) entry.inFlight -= 1;
    });

    next();
  };

  return {
    handler,
    size: () => actors.size,
    stop: () => clearInterval(timer),
  };
}
