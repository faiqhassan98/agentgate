import type { Request, Response, NextFunction } from 'express';
import type { Identity, IdentityProvider } from './identity';
import type { AuthFailureGate } from '../middleware/ipAuthBucket';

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
 *   - If a failure gate is provided, calls gate.onAuthFailure(req).
 *     limited=true  → 429 + Retry-After (no WWW-Authenticate).
 *     limited=false → consume token, then 401 + WWW-Authenticate: Bearer.
 *   - Without a gate: 401 + WWW-Authenticate: Bearer.
 */
export function authenticate(idp: IdentityProvider, gate?: AuthFailureGate) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const identity = await idp.identify(req);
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
