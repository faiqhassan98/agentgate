/**
 * Tests for the error middleware in src/app.ts via createApp:
 *   - ECONNREFUSED → 503 with Retry-After: 1
 *   - Unknown error → 500 with exactly one error-level log line (the request line);
 *     no auth token, body or error message in the output
 *   - Error after headers were sent → logged once, connection closed, never handed to
 *     Express's default handler (which would print the stack and message to stderr)
 */
jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));

// Set env vars before any imports so loadConfig() succeeds.
process.env.AGENT_ID               = 'em-agent-001';
process.env.AGENT_TOKEN            = 'em-agent-token-that-is-32-chars!!';
process.env.APPROVER_ID            = 'em-approver-001';
process.env.APPROVER_TOKEN         = 'em-approver-token-32-chars-long!';
process.env.AUDIT_HMAC_KEYS        = 'k1:em-audit-key-that-is-32chars!!!!';
process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
process.env.PAYLOAD_KEYS           = `k1:${'a'.repeat(64)}`;
process.env.PAYLOAD_ACTIVE_KEY_ID  = 'k1';
process.env.DATABASE_URL           = 'postgres://localhost/em_test_unused';
process.env.REDACTION_HMAC_KEY     = 'em-redaction-key-that-is-32chars!!';

import request from 'supertest';
import express from 'express';
import type { Pool } from 'pg';
import { createApp, errorMiddleware } from '../src/app';
import { httpLogger, requestId } from '../src/logging/http';
import { logs, rawLogs, clearLogs } from './helpers/logCapture';
import { loadConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { logger } from '../src/logger';

const AGENT_TOKEN = 'em-agent-token-that-is-32-chars!!';
const config = loadConfig();

function makeMockPool(err: unknown): Pool {
  return {
    query: jest.fn().mockRejectedValue(err),
    connect: jest.fn().mockRejectedValue(err),
    end: jest.fn().mockResolvedValue(undefined),
    on: jest.fn(),
  } as unknown as Pool;
}

function makeTestCatalog(): ToolCatalog {
  const c = new ToolCatalog();
  c.register('em_read', {
    actionClass: 'read',
    riskTier: 1,
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
      maxProperties: 0,
    },
  });
  return c;
}

function agentHeaders() {
  return { Authorization: `Bearer ${AGENT_TOKEN}` };
}

describe('app.ts error middleware — 503 (unavailable)', () => {
  it('service throws ECONNREFUSED → 503 with Retry-After: 1 header', async () => {
    const econnErr = Object.assign(new Error('connection refused'), { code: 'ECONNREFUSED' });
    const app = createApp(config, makeMockPool(econnErr), makeTestCatalog());

    const res = await request(app).post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: 'em-key-1', tool_name: 'em_read', payload: {} });

    expect(res.status).toBe(503);
    expect(res.headers['retry-after']).toBe('1');
    expect(res.body.error).toBe('UNAVAILABLE');
  });
});

describe('app.ts error middleware — 500 (internal) + structured logging', () => {
  it('unknown error → 500 + exactly one error log line; no token, body or error message in output', async () => {
    const internalErr = new Error('disk full near super-secret-value');
    const app = createApp(config, makeMockPool(internalErr), makeTestCatalog());
    clearLogs();

    const secretBody = {
      idempotency_key: 'em-secret-idem-key-99',
      tool_name: 'em_read',
      payload: { sensitive: 'super-secret-value' },
    };
    const res = await request(app).post('/actions')
      .set(agentHeaders())
      .send(secretBody);

    expect(res.status).toBe(500);
    expect(res.body).toEqual({ error: 'internal' });

    const errorLines = logs().filter(l => (l['level'] as number) >= 50);
    expect(errorLines).toHaveLength(1);
    const line = errorLines[0]!;
    expect(line['msg']).toBe('request failed');
    expect(line['req_id']).toBe(res.headers['x-request-id']);
    expect(line['req']).toEqual(expect.objectContaining({ method: 'POST', path: '/actions' }));
    expect(line['res']).toEqual(expect.objectContaining({ status: 500 }));
    expect(line['actor_id']).toBe('em-agent-001');
    const err = line['err'] as Record<string, unknown>;
    expect(err['name']).toBe('Error');
    expect(err['message']).toBeUndefined();
    expect(Array.isArray(err['stack'])).toBe(true);

    const out = rawLogs();
    expect(out).not.toContain(AGENT_TOKEN);
    expect(out).not.toContain('super-secret-value');
    expect(out).not.toContain('em-secret-idem-key-99');
    expect(out).not.toContain('disk full');
  });
});

describe('error middleware — error after headers were sent', () => {
  it('logs once through the logger, closes the connection, never calls next(err)', async () => {
    const app = express();
    app.use(requestId());
    app.use(httpLogger(logger));
    app.get('/stream', (_req, res, next) => {
      res.status(200).type('text/plain');
      res.write('partial');
      next(new Error('stream broke while reading super-secret-value'));
    });
    const next = jest.fn();
    app.use((err: unknown, req: express.Request, res: express.Response, _n: express.NextFunction) =>
      errorMiddleware(err, req, res, next));

    const stderr = jest.spyOn(process.stderr, 'write');
    const consoleError = jest.spyOn(console, 'error');
    clearLogs();
    try {
      await expect(request(app).get('/stream')).rejects.toThrow();
      // Let the close event reach pino-http.
      await new Promise(r => setTimeout(r, 50));
      expect(next).not.toHaveBeenCalled();
      expect(stderr).not.toHaveBeenCalled();
      expect(consoleError).not.toHaveBeenCalled();
    } finally {
      stderr.mockRestore();
      consoleError.mockRestore();
    }

    const errorLines = logs().filter(l => (l['level'] as number) >= 50);
    expect(errorLines).toHaveLength(1);
    expect((errorLines[0]!['err'] as Record<string, unknown>)['name']).toBe('Error');
    expect(rawLogs()).not.toContain('super-secret-value');
    expect(rawLogs()).not.toContain('stream broke');
  });
});
