import type { Request, Response, NextFunction, RequestHandler } from 'express';

const MAX_BODY_BYTES = 300 * 1024; // matches express.json limit
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

/**
 * Pre-authentication checks that run before the JSON parser:
 *   - POST/PUT/PATCH with Content-Length > 300 KB → 413 (body is not read)
 *   - POST/PUT/PATCH with a non-JSON Content-Type → 415
 *
 * Register before express.json(). The /health route should be registered
 * before this middleware to remain exempt.
 */
export function preAuthAdmission(): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!BODY_METHODS.has(req.method)) { next(); return; }

    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > MAX_BODY_BYTES) {
      res.status(413).json({ error: 'PAYLOAD_TOO_LARGE' });
      return;
    }

    const ct = req.headers['content-type'] ?? '';
    const mime = ct.split(';')[0].trim().toLowerCase();
    if (mime !== 'application/json') {
      res.status(415).json({ error: 'UNSUPPORTED_MEDIA_TYPE' });
      return;
    }

    next();
  };
}
