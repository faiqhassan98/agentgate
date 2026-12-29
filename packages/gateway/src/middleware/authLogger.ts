import type { Request, Response, NextFunction } from 'express';
import { logger } from '../logger';

/**
 * Attaches a finish listener that logs a structured warn line for every 401 or
 * 403 response.  Must be registered BEFORE authenticate so the listener is
 * in place even when authenticate terminates the response synchronously.
 * Logs through the gateway logger; never includes a header.
 */
export function authLogger() {
  return (req: Request, res: Response, next: NextFunction): void => {
    res.on('finish', () => {
      const status = res.statusCode;
      if (status === 401 || status === 403) {
        logger.warn({ step: 'auth_failure', req_id: req.id, status, method: req.method, path: req.path, ip: req.ip }, 'authentication failed');
      }
      if (status === 429 && res.locals['rateLimitReason'] === 'auth_rate_limited') {
        logger.warn({ step: 'auth_rate_limited', req_id: req.id, status, ip: req.ip, path: req.path }, 'authentication rate limited');
      }
    });
    next();
  };
}
