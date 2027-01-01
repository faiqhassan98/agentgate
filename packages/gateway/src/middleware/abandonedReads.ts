import type { RequestHandler } from 'express';
import { withReadSignal } from '../db/readAbort';

/**
 * Gives every GET a signal that aborts when its response closes before it was sent in full
 * (the client hung up, or a proxy timed out), for the reads the request makes
 * (src/db/readAbort.ts). Other methods have none: what they started is finished.
 */
export function abandonedReads(): RequestHandler {
  return (req, res, next) => {
    if (req.method !== 'GET') { next(); return; }
    const gone = new AbortController();
    if (res.destroyed) gone.abort();
    else res.once('close', () => { if (!res.writableFinished) gone.abort(); });
    withReadSignal(gone.signal, () => next());
  };
}
