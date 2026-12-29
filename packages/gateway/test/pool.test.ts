import request from 'supertest';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { EventEmitter } from 'node:events';
import {
  CLI_POOL_OPTIONS, PoolTimeoutError, QUERY_READ_TIMEOUT, ServiceUnavailableError, gatewayPoolOptions, isUnavailableError, withClient,
} from '../src/db/pool';
import type { Pool } from 'pg';

// ---------------------------------------------------------------------------
// isUnavailableError predicate
// ---------------------------------------------------------------------------
describe('isUnavailableError', () => {
  it('returns true for PoolTimeoutError', () => {
    expect(isUnavailableError(new PoolTimeoutError(new Error('x')))).toBe(true);
  });

  it('returns true for PostgreSQL 57014 (statement_timeout)', () => {
    expect(isUnavailableError({ code: '57014' })).toBe(true);
  });

  it('returns true for PostgreSQL 55P03 (lock_not_available)', () => {
    expect(isUnavailableError({ code: '55P03' })).toBe(true);
  });

  // Additional SQLSTATE codes
  it('returns true for PostgreSQL 57P01 (admin_shutdown)', () => {
    expect(isUnavailableError({ code: '57P01' })).toBe(true);
  });
  it('returns true for PostgreSQL 57P02 (crash_shutdown)', () => {
    expect(isUnavailableError({ code: '57P02' })).toBe(true);
  });
  it('returns true for PostgreSQL 57P03 (cannot_connect_now)', () => {
    expect(isUnavailableError({ code: '57P03' })).toBe(true);
  });
  it('returns true for PostgreSQL 53300 (too_many_connections)', () => {
    expect(isUnavailableError({ code: '53300' })).toBe(true);
  });
  it('returns true for SQLSTATE class-08 connection exception (08006)', () => {
    expect(isUnavailableError({ code: '08006' })).toBe(true);
  });
  it('returns true for SQLSTATE class-08 connection does not exist (08003)', () => {
    expect(isUnavailableError({ code: '08003' })).toBe(true);
  });

  // Node network error codes
  it('returns true for Node ECONNREFUSED', () => {
    expect(isUnavailableError(Object.assign(new Error('connection refused'), { code: 'ECONNREFUSED' }))).toBe(true);
  });
  it('returns true for Node ECONNRESET', () => {
    expect(isUnavailableError(Object.assign(new Error('connection reset'), { code: 'ECONNRESET' }))).toBe(true);
  });
  it('returns true for Node ETIMEDOUT', () => {
    expect(isUnavailableError(Object.assign(new Error('connection timed out'), { code: 'ETIMEDOUT' }))).toBe(true);
  });
  it('returns true for Node EPIPE', () => {
    expect(isUnavailableError(Object.assign(new Error('broken pipe'), { code: 'EPIPE' }))).toBe(true);
  });

  // pg client error messages
  it('returns true for "Connection terminated unexpectedly"', () => {
    expect(isUnavailableError(new Error('Connection terminated unexpectedly'))).toBe(true);
  });
  it('returns true for "Client has encountered a connection error and is not queryable"', () => {
    expect(isUnavailableError(
      new Error('Client has encountered a connection error and is not queryable'),
    )).toBe(true);
  });

  // Must NOT match
  it('returns false for a regular Error', () => {
    expect(isUnavailableError(new Error('something went wrong'))).toBe(false);
  });
  it('returns false for PostgreSQL 23505 (unique_violation — constraint error)', () => {
    expect(isUnavailableError({ code: '23505' })).toBe(false);
  });
  it('returns false for null / undefined', () => {
    expect(isUnavailableError(null)).toBe(false);
    expect(isUnavailableError(undefined)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// withClient — the only checkout path: timeouts, error listener, broken clients
// ---------------------------------------------------------------------------
describe('withClient', () => {
  it('re-throws pool timeout as PoolTimeoutError', async () => {
    const fakePool = {
      connect: jest.fn().mockRejectedValue(new Error('timeout exceeded when trying to connect')),
    } as unknown as Pool;
    await expect(withClient(fakePool, async () => 1)).rejects.toBeInstanceOf(PoolTimeoutError);
  });

  it('re-throws pool terminated timeout as PoolTimeoutError', async () => {
    const fakePool = {
      connect: jest.fn().mockRejectedValue(
        new Error('Connection terminated due to connection timeout'),
      ),
    } as unknown as Pool;
    await expect(withClient(fakePool, async () => 1)).rejects.toBeInstanceOf(PoolTimeoutError);
  });

  it('passes through non-timeout errors unchanged', async () => {
    const original = new Error('connection refused');
    const fakePool = {
      connect: jest.fn().mockRejectedValue(original),
    } as unknown as Pool;
    await expect(withClient(fakePool, async () => 1)).rejects.toBe(original);
  });

  /** A pg-like client: an EventEmitter with release() and pg's internal connection emitter. */
  function fakeClient() {
    const client = Object.assign(new EventEmitter(), {
      release: jest.fn(),
      connection: new EventEmitter(),
    });
    const pool = { connect: jest.fn().mockResolvedValue(client) } as unknown as Pool;
    return { client, pool };
  }

  it('returns fn\'s result and releases a healthy client back to the pool (no error)', async () => {
    const { client, pool } = fakeClient();
    await expect(withClient(pool, async c => { expect(c).toBe(client); return 42; })).resolves.toBe(42);
    expect(client.release).toHaveBeenCalledTimes(1);
    expect(client.release).toHaveBeenCalledWith(undefined);
    expect(client.listenerCount('error')).toBe(0);
    expect(client.connection.listenerCount('readyForQuery')).toBe(0);
  });

  it('listens for client errors during the checkout, so a dropped connection is not an uncaught exception', async () => {
    const { client, pool } = fakeClient();
    await withClient(pool, async () => {
      expect(client.listenerCount('error')).toBe(1);
      // Without a listener, emit('error') throws synchronously.
      expect(() => client.emit('error', new Error('Connection terminated unexpectedly'))).not.toThrow();
    });
    // Reported error → released with an error, so pg-pool destroys the client.
    expect(client.release).toHaveBeenCalledWith(expect.objectContaining({ message: 'Connection terminated unexpectedly' }));
    expect(client.listenerCount('error')).toBe(0);
  });

  it('destroys the client when fn throws, and rethrows the original error', async () => {
    const { client, pool } = fakeClient();
    const boom = new Error('boom');
    await expect(withClient(pool, async () => { throw boom; })).rejects.toBe(boom);
    expect(client.release).toHaveBeenCalledWith(boom);
  });

  it('destroys a client returned inside a transaction (Postgres last said T or E)', async () => {
    for (const status of ['T', 'E']) {
      const { client, pool } = fakeClient();
      await withClient(pool, async () => { client.connection.emit('readyForQuery', { name: 'readyForQuery', status }); });
      expect(client.release).toHaveBeenCalledWith(expect.any(Error));
    }
    const { client, pool } = fakeClient();
    await withClient(pool, async () => {
      client.connection.emit('readyForQuery', { status: 'T' });
      client.connection.emit('readyForQuery', { status: 'I' });
    });
    expect(client.release).toHaveBeenCalledWith(undefined);
  });
});

describe('ServiceUnavailableError', () => {
  it('counts as unavailable (503)', () => {
    expect(isUnavailableError(new ServiceUnavailableError('x'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 503 mapping in Express error middleware
// ---------------------------------------------------------------------------
function makeTestApp(thrownError: unknown) {
  const app = express();
  app.get('/boom', (_req, _res, next) => next(thrownError));

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (isUnavailableError(err)) {
      res.status(503).json({ error: 'UNAVAILABLE' });
      return;
    }
    res.status(500).json({ error: 'internal' });
  });

  return app;
}

describe('Express error middleware — 503 mapping', () => {
  it('maps PoolTimeoutError to 503', async () => {
    const app = makeTestApp(new PoolTimeoutError(new Error('timeout exceeded when trying to connect')));
    const res = await request(app).get('/boom');
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ error: 'UNAVAILABLE' });
  });

  it('maps PG 57014 (statement_timeout) to 503', async () => {
    const pgErr = Object.assign(new Error('canceling statement due to statement timeout'), { code: '57014' });
    const app = makeTestApp(pgErr);
    const res = await request(app).get('/boom');
    expect(res.status).toBe(503);
  });

  it('maps PG 55P03 (lock_not_available) to 503', async () => {
    const pgErr = Object.assign(new Error('could not obtain lock on row in relation'), { code: '55P03' });
    const app = makeTestApp(pgErr);
    const res = await request(app).get('/boom');
    expect(res.status).toBe(503);
  });

  it('leaves other errors as 500', async () => {
    const app = makeTestApp(new Error('disk full'));
    const res = await request(app).get('/boom');
    expect(res.status).toBe(500);
  });
});

// ---------------------------------------------------------------------------
// Unavailable: DNS / routing / failover / resource errors, client-side timeouts
// ---------------------------------------------------------------------------
describe('isUnavailableError: network, failover and resource errors', () => {
  it.each(['ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN', 'ECONNABORTED'])('%s', code => {
    expect(isUnavailableError(Object.assign(new Error(`connect ${code}`), { code }))).toBe(true);
  });
  it('25006 (read_only_sql_transaction: a standby, mid-failover)', () => {
    expect(isUnavailableError({ code: '25006' })).toBe(true);
  });
  it.each(['53000', '53100', '53200', '53300', '53400'])('class 53 insufficient resources: %s', code => {
    expect(isUnavailableError({ code })).toBe(true);
  });
  it("pg's client-side query timeout ('Query read timeout')", () => {
    expect(isUnavailableError(new Error(QUERY_READ_TIMEOUT))).toBe(true);
  });
  it('an AggregateError (dual-stack connect) whose errors are all unavailable', () => {
    const agg = new AggregateError([
      Object.assign(new Error('connect ECONNREFUSED ::1:5432'), { code: 'ECONNREFUSED' }),
      Object.assign(new Error('connect ENETUNREACH 10.0.0.1:5432'), { code: 'ENETUNREACH' }),
    ]);
    expect(isUnavailableError(agg)).toBe(true);
  });
  it('not an AggregateError with any other error in it, an empty one, or one nested too deep', () => {
    expect(isUnavailableError(new AggregateError([{ code: 'ECONNREFUSED' }, { code: '23505' }]))).toBe(false);
    expect(isUnavailableError(new AggregateError([]))).toBe(false);
    const deep = new AggregateError([new AggregateError([new AggregateError([{ code: 'ECONNREFUSED' }])])]);
    expect(isUnavailableError(deep)).toBe(false);
  });
  it('still not: other 25xxx / 5xxxx codes, or a message that merely mentions a timeout', () => {
    for (const code of ['25001', '25P02', '54000', '42501', '22P02']) expect(isUnavailableError({ code })).toBe(false);
    expect(isUnavailableError(new Error('Query read timeout while parsing'))).toBe(false);
  });
});

describe('gatewayPoolOptions', () => {
  it('keepalive, and a client-side query timeout above the role statement_timeout', () => {
    expect(gatewayPoolOptions(5000)).toEqual({ keepAlive: true, keepAliveInitialDelayMillis: 10_000, query_timeout: 10_000 });
    expect(gatewayPoolOptions(30_000).query_timeout).toBe(35_000);
  });
  it('refuses a role with no statement_timeout (0), or a value that is not a positive integer', () => {
    for (const v of [0, -1, NaN, 1.5]) expect(() => gatewayPoolOptions(v)).toThrow(/statement_timeout/);
  });
  it('CLIs: keepalive and a fixed 60 s query timeout', () => {
    expect(CLI_POOL_OPTIONS).toEqual({ keepAlive: true, keepAliveInitialDelayMillis: 10_000, query_timeout: 60_000 });
  });
});

describe('withClient: a query that hits the client-side timeout', () => {
  function stallingClient(result: () => Promise<unknown>) {
    const stream = { destroy: jest.fn() };
    const client = Object.assign(new EventEmitter(), {
      release: jest.fn(),
      connection: Object.assign(new EventEmitter(), { stream }),
    });
    Object.setPrototypeOf(client, Object.assign(Object.create(EventEmitter.prototype) as object, { query: jest.fn(result) }));
    const pool = { connect: jest.fn().mockResolvedValue(client) } as unknown as Pool;
    return { client, pool, stream };
  }

  it('destroys the connection and releases the client with the error', async () => {
    const timeout = new Error(QUERY_READ_TIMEOUT);
    const { client, pool, stream } = stallingClient(() => Promise.reject(timeout));
    await expect(withClient(pool, c => c.query('SELECT 1'))).rejects.toBe(timeout);
    expect(stream.destroy).toHaveBeenCalledTimes(1);
    expect(client.release).toHaveBeenCalledWith(timeout);
    // The per-checkout override is gone: the client is back to its own query.
    expect(Object.prototype.hasOwnProperty.call(client, 'query')).toBe(false);
  });

  it('marks the client broken even when fn catches the timeout (it is never reused)', async () => {
    const timeout = new Error(QUERY_READ_TIMEOUT);
    const { client, pool, stream } = stallingClient(() => Promise.reject(timeout));
    await withClient(pool, async c => { await c.query('SELECT 1').catch(() => undefined); });
    expect(stream.destroy).toHaveBeenCalledTimes(1);
    expect(client.release).toHaveBeenCalledWith(timeout);
  });

  it('leaves the connection alone for other query errors and successes', async () => {
    const other = Object.assign(new Error('duplicate key'), { code: '23505' });
    const failing = stallingClient(() => Promise.reject(other));
    await withClient(failing.pool, async c => { await c.query('SELECT 1').catch(() => undefined); });
    expect(failing.stream.destroy).not.toHaveBeenCalled();
    expect(failing.client.release).toHaveBeenCalledWith(undefined);
    const ok = stallingClient(() => Promise.resolve({ rows: [] }));
    await withClient(ok.pool, c => c.query('SELECT 1'));
    expect(ok.stream.destroy).not.toHaveBeenCalled();
    expect(ok.client.release).toHaveBeenCalledWith(undefined);
  });
});
