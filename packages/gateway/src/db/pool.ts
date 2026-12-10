import type { Pool, PoolClient } from 'pg';

/** Thrown by connectFromPool when the connection pool is exhausted (timeout). */
export class PoolTimeoutError extends Error {
  readonly cause: Error;
  constructor(original: Error) {
    super(`pool connection timeout: ${original.message}`);
    this.name = 'PoolTimeoutError';
    this.cause = original;
  }
}

/** pg-pool connection-timeout error messages (from pg-pool/index.js). */
function isPoolTimeoutMessage(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return (
    err.message === 'timeout exceeded when trying to connect' ||
    err.message.startsWith('Connection terminated due to connection timeout')
  );
}

/**
 * Returns true when err signals a transient DB unavailability that should map
 * to HTTP 503: a typed PoolTimeoutError, a raw pg-pool timeout (from pool.query()),
 * a pg statement_timeout (57014), or a lock_timeout / lock_not_available (55P03).
 */
export function isUnavailableError(err: unknown): boolean {
  if (err instanceof PoolTimeoutError) return true;
  if (isPoolTimeoutMessage(err)) return true;
  if (err != null && typeof err === 'object') {
    const code = (err as { code?: unknown }).code;
    if (code === '57014' || code === '55P03') return true;
  }
  return false;
}

/**
 * Wrapper around pool.connect() that re-throws pool timeout errors as
 * PoolTimeoutError so callers and middleware can detect them reliably
 * without string-matching the pg-pool error message.
 */
export async function connectFromPool(pool: Pool): Promise<PoolClient> {
  try {
    return await pool.connect();
  } catch (err) {
    if (isPoolTimeoutMessage(err)) throw new PoolTimeoutError(err as Error);
    throw err;
  }
}
