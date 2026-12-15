/**
 * Integration test: DB-down returns 503 for authenticated requests.
 *
 * Uses a pool pointed at an unreachable host to simulate DB unavailability.
 * Tests both valid-token (db mode) and that the app returns 503 not 500.
 */
import request from 'supertest';
import { Pool } from 'pg';
import { createApp } from '../src/app';
import { ToolCatalog } from '../src/tools/registry';
import { DbTokenIdentityProvider } from '../src/auth/dbIdentity';
import { loadConfig } from '../src/config';

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-001';
const APPROVER_ID    = 'approver-001';
const AUDIT_KEY      = 'test-audit-key-that-is-32-chars!!';
const ENC_KEY_HEX    = 'a'.repeat(64);
const REDACTION_KEY  = 'test-redaction-key-is-32-chars!!';
const PEPPER         = 'db-down-test-pepper-32-chars-ok!';

// Pool pointed at a port that refuses connections — simulates DB unavailable.
const deadPool = new Pool({
  connectionString: 'postgres://postgres:postgres@127.0.0.1:19999/nonexistent',
  connectionTimeoutMillis: 500,
  max: 2,
});

afterAll(async () => {
  await deadPool.end().catch(() => { /* ignore */ });
});

describe('DB-down: env mode — valid token, DB unavailable on action route', () => {
  let envApp: ReturnType<typeof createApp>;

  beforeAll(() => {
    process.env.DATABASE_URL              = 'postgres://postgres:postgres@127.0.0.1:19999/nonexistent';
    process.env.AGENT_ID                  = AGENT_ID;
    process.env.AGENT_TOKEN               = AGENT_TOKEN;
    process.env.APPROVER_ID               = APPROVER_ID;
    process.env.APPROVER_TOKEN            = APPROVER_TOKEN;
    process.env.AUDIT_HMAC_KEYS           = `k1:${AUDIT_KEY}`;
    process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
    process.env.PAYLOAD_KEYS              = `k1:${ENC_KEY_HEX}`;
    process.env.PAYLOAD_ACTIVE_KEY_ID     = 'k1';
    process.env.REDACTION_HMAC_KEY        = REDACTION_KEY;
    delete process.env.IDENTITY_TABLE_MODE;
    delete process.env.TOKEN_HMAC_PEPPER;

    const cfg = loadConfig();
    // Register a read tool with no resourceKey so all policy rules pass and the
    // request reaches the DB (where it will fail with 503).
    const catalog = new ToolCatalog();
    catalog.register('echo_ok', {
      actionClass: 'read',
      riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0, properties: {} },
    });
    envApp = createApp(cfg, deadPool, catalog);
  });

  afterAll(() => { envApp?.stop(); });

  it('POST /actions with valid agent token returns 503 when DB is down', async () => {
    const res = await request(envApp)
      .post('/actions')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .send({
        idempotency_key: 'db-down-test-01',
        tool_name: 'echo_ok',
        payload: {},
      });
    expect(res.status).toBe(503);
    expect(res.body.error).toMatch(/UNAVAILABLE|unavailable/i);
  });

  it('POST /actions with invalid token returns 401 (no DB hit for env mode)', async () => {
    const res = await request(envApp)
      .post('/actions')
      .set('Authorization', 'Bearer wrong-token-that-is-not-right!!');
    // env mode: auth is memory-only, so a bad token is 401 even when DB is down
    expect(res.status).toBe(401);
  });
});

describe('DB-down: db mode — DbTokenIdentityProvider returns 503', () => {
  let dbApp: ReturnType<typeof createApp>;

  beforeAll(() => {
    process.env.DATABASE_URL              = 'postgres://postgres:postgres@127.0.0.1:19999/nonexistent';
    process.env.IDENTITY_TABLE_MODE       = 'db';
    process.env.TOKEN_HMAC_PEPPER         = PEPPER;
    process.env.AUDIT_HMAC_KEYS           = `k1:${AUDIT_KEY}`;
    process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
    process.env.PAYLOAD_KEYS              = `k1:${ENC_KEY_HEX}`;
    process.env.PAYLOAD_ACTIVE_KEY_ID     = 'k1';
    process.env.REDACTION_HMAC_KEY        = REDACTION_KEY;
    delete process.env.AGENT_ID;
    delete process.env.AGENT_TOKEN;
    delete process.env.APPROVER_ID;
    delete process.env.APPROVER_TOKEN;

    const cfg = loadConfig();
    const idp = new DbTokenIdentityProvider(deadPool, PEPPER, 0); // cache disabled
    const dbCatalog = new ToolCatalog();
    dbCatalog.register('echo_ok', {
      actionClass: 'read',
      riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0, properties: {} },
    });
    dbApp = createApp(cfg, deadPool, dbCatalog, undefined, undefined, idp);
  });

  afterAll(() => { dbApp?.stop(); });

  it('any request returns 503 when DB is down and cache is empty', async () => {
    // With DB down, DbTokenIdentityProvider.identify() throws DbUnavailableError → 503
    const res = await request(dbApp)
      .post('/actions')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .send({
        idempotency_key: 'db-down-dbmode-01',
        tool_name: 'echo_ok',
        payload: {},
      });
    expect(res.status).toBe(503);
  });

  it('request with no token returns 401 (no DB hit needed)', async () => {
    const res = await request(dbApp)
      .post('/actions');
    // No bearer token → extractBearer returns null → identify returns null → 401
    expect(res.status).toBe(401);
  });
});
