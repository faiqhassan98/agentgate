/**
 * Integration tests for PoolTimeoutError and pg_sleep/statement_timeout.
 * Requires a live Postgres instance (DATABASE_URL or the default test URL).
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { PoolTimeoutError, connectFromPool, isUnavailableError } from '../src/db/pool';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const DB_URL       = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const AGENT_TOKEN  = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID     = 'agent-001';
const APPROVER_ID  = 'approver-001';
const ENC_KEY_HEX  = 'a'.repeat(64);
const AUDIT_KEY    = 'test-audit-key-that-is-32-chars!!';

let pool: Pool;
let catalog: ToolCatalog;

beforeAll(async () => {
  process.env.DATABASE_URL         = DB_URL;
  process.env.AGENT_ID             = AGENT_ID;
  process.env.AGENT_TOKEN          = AGENT_TOKEN;
  process.env.APPROVER_ID          = APPROVER_ID;
  process.env.APPROVER_TOKEN       = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS      = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS         = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY   = 'pool-redaction-key-that-is-32ch!';

  pool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// connectFromPool timeout: max:1 pool, hold the connection, then try another
// ---------------------------------------------------------------------------
test('connectFromPool throws PoolTimeoutError when pool is exhausted', async () => {
  const tinyPool = new Pool({ connectionString: DB_URL, max: 1, connectionTimeoutMillis: 100 });
  const held = await tinyPool.connect(); // occupy the only slot
  try {
    await expect(connectFromPool(tinyPool)).rejects.toBeInstanceOf(PoolTimeoutError);
  } finally {
    held.release();
    await tinyPool.end();
  }
}, 5000);

// ---------------------------------------------------------------------------
// pg_sleep + statement_timeout → 57014 → isUnavailableError → 503
// ---------------------------------------------------------------------------
test('statement_timeout on pg_sleep produces code 57014 and isUnavailableError is true', async () => {
  const c = await pool.connect();
  try {
    await c.query('SET statement_timeout = 50'); // 50ms
    let caughtErr: unknown;
    try {
      await c.query('SELECT pg_sleep(10)');
    } catch (err) {
      caughtErr = err;
    }
    expect(caughtErr).toBeTruthy();
    expect((caughtErr as { code?: string }).code).toBe('57014');
    expect(isUnavailableError(caughtErr)).toBe(true);
  } finally {
    c.release();
  }
}, 5000);

// ---------------------------------------------------------------------------
// End-to-end: a route whose underlying pool query times out returns 503
// ---------------------------------------------------------------------------
test('POST /actions returns 503 when the pool is exhausted', async () => {
  const tinyPool = new Pool({ connectionString: DB_URL, max: 1, connectionTimeoutMillis: 50 });
  const config = loadConfig();
  const app = createApp(config, tinyPool, catalog);

  const held = await tinyPool.connect(); // block the only slot
  try {
    const res = await request(app)
      .post('/actions')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .send({ idempotency_key: 'pool-timeout-test', tool_name: 'test_write', payload: { x: 1 } });
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ error: 'UNAVAILABLE' });
  } finally {
    held.release();
    await tinyPool.end();
  }
}, 10000);

// ---------------------------------------------------------------------------
// pool.query() timeout (bypasses connectFromPool) → 503 via isUnavailableError
// ---------------------------------------------------------------------------
test('GET /approval/:id returns 503 when pool.query() times out', async () => {
  const { randomUUID } = await import('node:crypto');
  const tinyPool = new Pool({ connectionString: DB_URL, max: 1, connectionTimeoutMillis: 100 });
  const config = loadConfig();
  const app = createApp(config, tinyPool, catalog);

  const held = await tinyPool.connect(); // block the only slot so pool.query() times out
  try {
    const res = await request(app)
      .get(`/approval/${randomUUID()}`)
      .set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ error: 'UNAVAILABLE' });
  } finally {
    held.release();
    await tinyPool.end();
  }
}, 10000);
