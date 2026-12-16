import type { Request, Response, NextFunction, RequestHandler } from 'express';

const MAX_BODY_BYTES = 300 * 1024; // matches express.json limit
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH']);

/** True when the request carries a body (non-zero Content-Length or chunked Transfer-Encoding). */
function hasBody(req: Request): boolean {
  const cl = req.headers['content-length'];
  if (cl !== undefined && Number(cl) > 0) return true;
  return req.headers['transfer-encoding'] !== undefined;
}

/**
 * Pre-authentication checks that run before the JSON parser:
 *   - POST/PUT/PATCH with Content-Length > 300 KB → 413 (body is not read)
 *   - POST/PUT/PATCH with a body (Content-Length > 0 or Transfer-Encoding set)
 *     and a non-JSON Content-Type → 415
 *
 * Bodyless requests (no Content-Length or Transfer-Encoding) pass through
 * regardless of Content-Type so that endpoints that accept an empty body
 * (e.g. POST /approval/:id/reject) work without requiring a Content-Type header.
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

    if (hasBody(req)) {
      const ct = req.headers['content-type'] ?? '';
      const mime = (ct.split(';')[0] ?? '').trim().toLowerCase();
      if (mime !== 'application/json') {
        res.status(415).json({ error: 'UNSUPPORTED_MEDIA_TYPE' });
        return;
      }
    }

    next();
  };
}
