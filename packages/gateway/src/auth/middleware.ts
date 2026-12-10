import type { Request, Response, NextFunction } from 'express';
import type { Identity, IdentityProvider } from './identity';

export type { Role } from './identity';

declare global {
  namespace Express {
    interface Request {
      identity: Identity;
    }
  }
}

/**
 * Resolves the caller's identity via the given provider and sets req.identity.
 * Returns 401 if the provider returns null (missing or invalid token).
 */
export function authenticate(idp: IdentityProvider) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const identity = await idp.identify(req);
    if (!identity) {
      res.status(401).json({ error: 'Unauthorized' });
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
