import type { Request, Response, NextFunction } from 'express';

/**
 * Attaches a finish listener that logs a structured warn line for every 401 or
 * 403 response.  Must be registered BEFORE authenticate so the listener is
 * in place even when authenticate terminates the response synchronously.
 * Never includes the Authorization header value in the log output.
 */
export function authLogger() {
  return (req: Request, res: Response, next: NextFunction): void => {
    res.on('finish', () => {
      const status = res.statusCode;
      if (status === 401 || status === 403) {
        console.log(JSON.stringify({
          level: 'warn',
          step: 'auth_failure',
          status,
          method: req.method,
          path: req.path,
          ip: req.ip,
        }));
      }
      if (status === 429 && res.locals['rateLimitReason'] === 'auth_rate_limited') {
        console.log(JSON.stringify({
          level: 'warn',
          step: 'auth_rate_limited',
          status,
          ip: req.ip,
          path: req.path,
        }));
      }
    });
    next();
  };
}
