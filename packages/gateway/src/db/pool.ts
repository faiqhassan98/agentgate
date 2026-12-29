import type { EventEmitter } from 'node:events';
import type { Pool, PoolClient } from 'pg';
import { SafeMessageError } from '../logging/safeError';

/** Thrown by withClient when the connection pool is exhausted (timeout). */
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
 *   - PoolTimeoutError / raw pg-pool timeout messages, ServiceUnavailableError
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
  if (err instanceof PoolTimeoutError || err instanceof ServiceUnavailableError) return true;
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
 * A dependency the request needs is unavailable right now (for example an
 * audit write that must succeed before data is returned). Maps to 503 with
 * Retry-After, like a database outage.
 */
export class ServiceUnavailableError extends SafeMessageError {
  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = 'ServiceUnavailableError';
  }
}

function asError(err: unknown): Error {
  return err instanceof Error ? err : new SafeMessageError('client error', { type: typeof err });
}

/**
 * The only way to check a client out of a pool (enforced by lint: no
 * `.connect` anywhere else in src/).
 *
 * pg-pool removes its own 'error' listener while a client is checked out, and
 * a pg client emits 'error' whenever its connection dies (Postgres restart,
 * failover, pg_terminate_backend), even in the middle of a query. With no
 * listener that is an uncaught exception and the process exits. This helper:
 *  - listens for 'error' for the whole checkout (the failing query rejects on
 *    its own; the event itself only marks the client as broken);
 *  - releases the client with an error, so pg-pool destroys it instead of
 *    reusing it, when fn throws, the client reported an error, or Postgres
 *    last said the connection is still inside a transaction (ReadyForQuery
 *    status other than idle, e.g. after a ROLLBACK that failed). A client
 *    whose transaction state is unknown is never handed out again;
 *  - maps pool-exhaustion timeouts to PoolTimeoutError.
 */
export async function withClient<T>(pool: Pool, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  let client: PoolClient;
  try {
    client = await pool.connect();
  } catch (err) {
    if (isPoolTimeoutMessage(err)) throw new PoolTimeoutError(err as Error);
    throw err;
  }
  let broken: Error | null = null;
  const onError = (err: Error): void => { broken ??= asError(err); };
  client.on('error', onError);
  // 'I' idle, 'T' in a transaction, 'E' in a failed transaction (pg's internal connection emitter).
  let txStatus = 'I';
  const conn = (client as unknown as { connection?: EventEmitter }).connection;
  const onReady = (msg: { status?: unknown }): void => { if (typeof msg.status === 'string') txStatus = msg.status; };
  conn?.on('readyForQuery', onReady);
  let failure: Error | null = null;
  try {
    return await fn(client);
  } catch (err) {
    failure = asError(err);
    throw err;
  } finally {
    conn?.removeListener('readyForQuery', onReady);
    const dirty = txStatus !== 'I' ? new SafeMessageError('client returned inside a transaction', { status: txStatus }) : null;
    // release() re-attaches pg-pool's own listener synchronously, so there is no gap.
    client.release(failure ?? broken ?? dirty ?? undefined);
    client.removeListener('error', onError);
  }
}
