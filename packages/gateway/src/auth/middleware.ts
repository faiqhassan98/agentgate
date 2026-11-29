import type { Request, Response, NextFunction } from 'express';
import type { GatewayConfig } from '../config';
import { checkToken } from '../config';

export type Role = 'agent' | 'approver';

declare global {
  namespace Express {
    interface Request {
      identity: { actorId: string; role: Role };
      config: GatewayConfig;
    }
  }
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7);
  return token.length > 0 ? token : null;
}

/**
 * Checks the token against both configured tokens and sets req.identity.
 * Returns 401 on missing/invalid token. Never logs the token value.
 */
export function authenticate(config: GatewayConfig) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const token = extractBearer(req);
    if (!token) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }

    // Always run both checks so response time does not reveal which token type was tried.
    const isAgent    = checkToken(token, config.agentTokenHash);
    const isApprover = checkToken(token, config.approverTokenHash);

    if (isAgent) {
      req.identity = { actorId: config.agentId, role: 'agent' };
      req.config = config;
      next();
      return;
    }

    if (isApprover) {
      req.identity = { actorId: config.approverId, role: 'approver' };
      req.config = config;
      next();
      return;
    }

    res.status(401).json({ error: 'Unauthorized' });
  };
}

/** Returns 403 if the authenticated identity does not have the required role. */
export function requireRole(role: Role) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.identity?.role !== role) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    next();
  };
}
