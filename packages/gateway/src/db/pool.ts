import type { Pool, PoolClient } from 'pg';
import { SafeMessageError } from '../logging/safeError';

/** Thrown by connectFromPool when the connection pool is exhausted (timeout). */
export class PoolTimeoutError extends SafeMessageError {
  readonly cause: Error;
  constructor(original: Error) {
    super('pool connection timeout');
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
 * to HTTP 503. Matches:
 *   - PoolTimeoutError / raw pg-pool timeout messages
 *   - SQLSTATE: 57014 (statement_timeout), 55P03 (lock_timeout/lock_not_available),
 *     57P01 (admin_shutdown), 57P02 (crash_shutdown), 57P03 (cannot_connect_now),
 *     53300 (too_many_connections), any class-08 connection exception
 *   - Node network codes: ECONNREFUSED, ECONNRESET, ETIMEDOUT, EPIPE
 *   - pg client messages: 'Connection terminated unexpectedly',
 *     'Client has encountered a connection error and is not queryable'
 *
 * Does NOT match constraint violations (23xxx) or other application errors.
 */
export function isUnavailableError(err: unknown): boolean {
  if (err instanceof PoolTimeoutError) return true;
  if (isPoolTimeoutMessage(err)) return true;
  if (err != null && typeof err === 'object') {
    const e = err as { code?: unknown; message?: unknown };
    const code = e.code;
    if (typeof code === 'string') {
      if (
        code === '57014' || code === '55P03' ||
        code === '57P01' || code === '57P02' || code === '57P03' ||
        code === '53300' || code.startsWith('08')
      ) return true;
      if (
        code === 'ECONNREFUSED' || code === 'ECONNRESET' ||
        code === 'ETIMEDOUT' || code === 'EPIPE'
      ) return true;
    }
    const msg = e.message;
    if (
      msg === 'Connection terminated unexpectedly' ||
      msg === 'Client has encountered a connection error and is not queryable'
    ) return true;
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
