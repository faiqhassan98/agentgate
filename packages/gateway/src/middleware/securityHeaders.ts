import type { Request, Response, NextFunction } from 'express';
import type { GatewayConfig } from '../config';

export function securityHeaders(config: Pick<GatewayConfig, 'hsts'>) {
  return (_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (config.hsts) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    }
    next();
  };
}
