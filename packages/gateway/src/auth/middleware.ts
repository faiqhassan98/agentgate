import type { Request, Response, NextFunction } from 'express';
import type { Identity, IdentityProvider } from './identity';
import type { AuthFailureGate } from '../middleware/ipAuthBucket';
import { DbUnavailableError } from './dbIdentity';

export type { Role } from './identity';
export type { AuthFailureGate } from '../middleware/ipAuthBucket';

declare global {
  namespace Express {
    interface Request {
      identity: Identity;
    }
  }
}

/**
 * Resolves the caller's identity via the given provider and sets req.identity.
 *
 * On missing/invalid token:
 *   - IP gate is checked BEFORE the identity lookup to prevent DB flooding.
 *     peekLimit limited=true → 429 + Retry-After immediately (no DB query).
 *   - If a failure gate is provided, calls gate.onAuthFailure(req).
 *     limited=true  → 429 + Retry-After (no WWW-Authenticate).
 *     limited=false → consume token, then 401 + WWW-Authenticate: Bearer.
 *   - Without a gate: 401 + WWW-Authenticate: Bearer.
 */
export function authenticate(idp: IdentityProvider, gate?: AuthFailureGate) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    // Cache hit bypasses both peekLimit and DB lookup entirely.
    if (idp.fromCache) {
      const cached = idp.fromCache(req);
      if (cached !== undefined) {
        req.identity = cached!;
        next();
        return;
      }
    }

    // For DB-backed providers: check IP gate BEFORE the DB lookup to prevent
    // invalid-token floods from amplifying into DB queries.
    if (gate && idp.requiresPreAuthGate) {
      const peek = gate.peekLimit(req);
      if (peek.limited) {
        res.locals['rateLimitReason'] = 'auth_rate_limited';
        res.status(429).set('Retry-After', String(peek.retryAfterSec)).json({ error: 'AUTH_RATE_LIMITED' });
        return;
      }
    }
    let identity: Identity | null;
    try {
      identity = await idp.identify(req);
    } catch (err) {
      if (err instanceof DbUnavailableError) {
        res.status(503).set('Retry-After', '1').json({ error: 'UNAVAILABLE' });
        return;
      }
      throw err;
    }
    if (!identity) {
      if (gate) {
        const { limited, retryAfterSec } = gate.onAuthFailure(req);
        if (limited) {
          res.locals['rateLimitReason'] = 'auth_rate_limited';
          res.status(429).set('Retry-After', String(retryAfterSec)).json({ error: 'AUTH_RATE_LIMITED' });
          return;
        }
      }
      res.set('WWW-Authenticate', 'Bearer').status(401).json({ error: 'Unauthorized' });
      return;
    }
    req.identity = identity;
    next();
  };
}

/** Returns 403 if the authenticated identity does not have the required role. */
export function requireRole(role: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.identity?.role !== role) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    next();
  };
}
