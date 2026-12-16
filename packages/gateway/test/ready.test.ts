/**
 * Tests for the /ready readiness probe in src/app.ts.
 *
 * /health is liveness (always 200 if the process is up).
 * /ready is readiness (503 if DB is unreachable or catalog is not loaded).
 */

process.env.AGENT_ID               = 'ready-agent-001';
process.env.AGENT_TOKEN            = 'ready-agent-token-is-32-chars-min';
process.env.APPROVER_ID            = 'ready-approver-001';
process.env.APPROVER_TOKEN         = 'ready-approver-token-32chars-long!';
process.env.AUDIT_HMAC_KEYS        = 'k1:ready-audit-key-that-is-32-chars!';
process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
process.env.PAYLOAD_KEYS           = `k1:${'a'.repeat(64)}`;
process.env.PAYLOAD_ACTIVE_KEY_ID  = 'k1';
process.env.DATABASE_URL           = 'postgres://localhost/ready_test_unused';
process.env.REDACTION_HMAC_KEY     = 'ready-redaction-key-32-chars-long!!';

import request from 'supertest';
import type { Pool } from 'pg';
import { createApp } from '../src/app';
import { loadConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';

const config = loadConfig();
const configWithCatalog = { ...config, catalogVersion: 'abc123' };
const configNoCatalog   = { ...config, catalogVersion: undefined };

function makePool(err?: Error): Pool {
  return {
    query: err ? jest.fn().mockRejectedValue(err) : jest.fn().mockResolvedValue({ rows: [{ '?column?': 1 }], rowCount: 1 }),
    connect: jest.fn(),
    end: jest.fn().mockResolvedValue(undefined),
    on: jest.fn(),
  } as unknown as Pool;
}

function makeCatalog(): ToolCatalog {
  const c = new ToolCatalog();
  c.register('ready_tool', {
    actionClass: 'read',
    riskTier: 1,
    schema: { type: 'object', additionalProperties: false, properties: {}, maxProperties: 0 },
  });
  return c;
}

describe('/health (liveness)', () => {
  it('returns 200 regardless of pool state', async () => {
    const pool = makePool(new Error('db down'));
    const app = createApp(configWithCatalog, pool, makeCatalog());
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
  });
});

describe('/ready (readiness)', () => {
  it('returns 200 when pool is healthy and catalog is loaded', async () => {
    const app = createApp(configWithCatalog, makePool(), makeCatalog());
    const res = await request(app).get('/ready');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
  });

  it('returns 503 db_unavailable when pool.query throws', async () => {
    const app = createApp(configWithCatalog, makePool(new Error('connection refused')), makeCatalog());
    const res = await request(app).get('/ready');
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ ok: false, reason: 'db_unavailable' });
  });

  it('returns 503 catalog_not_loaded when catalogVersion is undefined', async () => {
    const app = createApp(configNoCatalog, makePool(), makeCatalog());
    const res = await request(app).get('/ready');
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ ok: false, reason: 'catalog_not_loaded' });
  });
});
