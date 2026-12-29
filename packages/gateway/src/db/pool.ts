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

/** pg's client-side query_timeout error message (pg/lib/client.js). */
export const QUERY_READ_TIMEOUT = 'Query read timeout';

/** First TCP keepalive probe after this much idle time on a connection. */
export const DB_KEEPALIVE_INITIAL_DELAY_MS = 10_000;
/** The client gives up on a query this long after the server-side statement_timeout would have. */
export const DB_QUERY_TIMEOUT_MARGIN_MS = 5_000;
/** CLIs: one fixed client-side query timeout (their roles may have no statement_timeout). */
export const CLI_QUERY_TIMEOUT_MS = 60_000;

/** Pool options for the CLIs: keepalive and a generous client-side query timeout. */
export const CLI_POOL_OPTIONS = {
  keepAlive: true,
  keepAliveInitialDelayMillis: DB_KEEPALIVE_INITIAL_DELAY_MS,
  query_timeout: CLI_QUERY_TIMEOUT_MS,
} as const;

/**
 * The gateway pool's network safety, from the database role's statement_timeout
 * (ms; from pg_settings at startup).
 *  - TCP keepalive, so a connection whose peer vanished is noticed while idle.
 *  - query_timeout (client side) = statement_timeout + margin. Postgres cancels a
 *    slow query first, with 57014; the client-side limit only fires when the
 *    connection itself stopped answering (a silent network stall), and that
 *    counts as unavailable. withClient then destroys the connection.
 * A role with no statement_timeout (0) is refused: there would be no server-side
 * limit to stay above, and a stalled query could hold locks indefinitely.
 */
export function gatewayPoolOptions(statementTimeoutMs: number): {
  keepAlive: true; keepAliveInitialDelayMillis: number; query_timeout: number;
} {
  if (!Number.isInteger(statementTimeoutMs) || statementTimeoutMs <= 0) {
    throw new SafeMessageError(
      'the database role has no statement_timeout; set one (migration 007 sets 5s for agentgate_app) before starting the gateway',
      { statementTimeoutMs: String(statementTimeoutMs) },
    );
  }
  return {
    keepAlive: true,
    keepAliveInitialDelayMillis: DB_KEEPALIVE_INITIAL_DELAY_MS,
    query_timeout: statementTimeoutMs + DB_QUERY_TIMEOUT_MARGIN_MS,
  };
}

/** pg-pool connection-timeout error messages (from pg-pool/index.js). */
function isPoolTimeoutMessage(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return (
    err.message === 'timeout exceeded when trying to connect' ||
    err.message.startsWith('Connection terminated due to connection timeout')
  );
}

/** Node network error codes that mean the database host can't be reached (now). */
const NETWORK_CODES = new Set([
  'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE',
  'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN', 'ECONNABORTED',
]);

/** pg client messages for a connection that is gone or stalled. */
const CONNECTION_MESSAGES = new Set([
  'Connection terminated unexpectedly',
  'Client has encountered a connection error and is not queryable',
  // Client-side query_timeout (see gatewayPoolOptions): the connection stopped answering.
  QUERY_READ_TIMEOUT,
]);

/**
 * Returns true when err signals a transient DB unavailability that should map
 * to HTTP 503. Matches:
 *   - PoolTimeoutError / raw pg-pool timeout messages, ServiceUnavailableError
 *   - SQLSTATE: 57014 (statement_timeout), 55P03 (lock_timeout/lock_not_available),
 *     57P01 (admin_shutdown), 57P02 (crash_shutdown), 57P03 (cannot_connect_now),
 *     25006 (read_only_sql_transaction: connected to a standby, e.g. mid-failover),
 *     any class-53 insufficient resources (53000, 53100 disk full, 53200 out of
 *     memory, 53300 too many connections, 53400), any class-08 connection exception
 *   - Node network codes: ECONNREFUSED, ECONNRESET, ETIMEDOUT, EPIPE, ENOTFOUND,
 *     EAI_AGAIN, EHOSTUNREACH, ENETUNREACH, ENETDOWN, ECONNABORTED
 *   - pg client messages: 'Connection terminated unexpectedly',
 *     'Client has encountered a connection error and is not queryable',
 *     'Query read timeout'
 *   - an AggregateError (Node's dual-stack connect) whose errors all match
 *
 * Does NOT match constraint violations (23xxx) or other application errors.
 */
export function isUnavailableError(err: unknown, depth = 0): boolean {
  if (err instanceof PoolTimeoutError || err instanceof ServiceUnavailableError) return true;
  if (isPoolTimeoutMessage(err)) return true;
  if (err != null && typeof err === 'object') {
    const e = err as { code?: unknown; message?: unknown; errors?: unknown };
    const code = e.code;
    if (typeof code === 'string') {
      if (
        code === '57014' || code === '55P03' ||
        code === '57P01' || code === '57P02' || code === '57P03' ||
        code === '25006' || code.startsWith('53') || code.startsWith('08')
      ) return true;
      if (NETWORK_CODES.has(code)) return true;
    }
    if (typeof e.message === 'string' && CONNECTION_MESSAGES.has(e.message)) return true;
    if (depth < 2 && Array.isArray(e.errors) && e.errors.length > 0) {
      return e.errors.every(inner => isUnavailableError(inner, depth + 1));
    }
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
 *  - destroys the connection as soon as a query hits the client-side
 *    query_timeout: pg leaves a timed-out query's connection open, so a
 *    ROLLBACK after it would wait for the dead query and time out again.
 *    Destroyed, the follow-up fails at once and Postgres, seeing the socket
 *    close, rolls back whatever it was doing;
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
  const conn = (client as unknown as { connection?: EventEmitter & { stream?: { destroy(): void } } }).connection;
  const onReady = (msg: { status?: unknown }): void => { if (typeof msg.status === 'string') txStatus = msg.status; };
  conn?.on('readyForQuery', onReady);
  // For this checkout only: a query that times out on the client side kills the connection.
  const query = client.query;
  const ownQuery = function (this: PoolClient, ...args: unknown[]): unknown {
    const r = (query as (...a: unknown[]) => unknown).apply(client, args);
    if (r instanceof Promise) {
      r.then(undefined, (err: unknown) => {
        if (err instanceof Error && err.message === QUERY_READ_TIMEOUT) {
          broken ??= err;
          conn?.stream?.destroy();
        }
      });
    }
    return r;
  };
  (client as unknown as { query: unknown }).query = ownQuery;
  let failure: Error | null = null;
  try {
    return await fn(client);
  } catch (err) {
    failure = asError(err);
    throw err;
  } finally {
    conn?.removeListener('readyForQuery', onReady);
    delete (client as unknown as { query?: unknown }).query; // back to Client.prototype.query
    const dirty = txStatus !== 'I' ? new SafeMessageError('client returned inside a transaction', { status: txStatus }) : null;
    // release() re-attaches pg-pool's own listener synchronously, so there is no gap.
    client.release(failure ?? broken ?? dirty ?? undefined);
    client.removeListener('error', onError);
  }
}
