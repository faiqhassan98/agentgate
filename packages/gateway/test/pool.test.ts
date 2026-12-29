import request from 'supertest';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { EventEmitter } from 'node:events';
import { PoolTimeoutError, ServiceUnavailableError, isUnavailableError, withClient } from '../src/db/pool';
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
