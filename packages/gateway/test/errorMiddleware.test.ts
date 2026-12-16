/**
 * Tests for the error middleware in src/app.ts via createApp:
 *   - ECONNREFUSED → 503 with Retry-After: 1
 *   - Unknown error → 500 with exactly one structured log line; no auth token or body in log
 */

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
import type { Pool } from 'pg';
import { createApp } from '../src/app';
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
  it('unknown error → 500 + exactly one structured log entry; log contains no auth token or request body', async () => {
    const internalErr = new Error('disk full');
    const app = createApp(config, makeMockPool(internalErr), makeTestCatalog());

    const errorSpy = jest.spyOn(logger, 'error').mockImplementation(() => logger);
    try {
      const secretBody = {
        idempotency_key: 'em-secret-idem-key-99',
        tool_name: 'em_read',
        payload: { sensitive: 'super-secret-value' },
      };
      const res = await request(app).post('/actions')
        .set(agentHeaders())
        .send(secretBody);

      expect(res.status).toBe(500);

      // Exactly one log call
      expect(errorSpy).toHaveBeenCalledTimes(1);

      const logObj = errorSpy.mock.calls[0]?.[0] as Record<string, unknown>;
      expect(typeof logObj).toBe('object');

      // Must have expected structured fields
      expect(logObj['status']).toBe(500);
      expect(typeof logObj['method']).toBe('string');
      expect(typeof logObj['path']).toBe('string');

      // Serialise to check no token or body leaks into the log object
      const serialised = JSON.stringify(logObj);
      expect(serialised).not.toContain(AGENT_TOKEN);
      expect(serialised).not.toContain('super-secret-value');
      expect(serialised).not.toContain('em-secret-idem-key-99');
    } finally {
      errorSpy.mockRestore();
    }
  });
});
