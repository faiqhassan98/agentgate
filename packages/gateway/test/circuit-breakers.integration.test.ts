import { Pool } from 'pg';
import { performance } from 'node:perf_hooks';
import { join } from 'node:path';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { ToolCatalog } from '../src/tools/registry';
import { testDatabaseUrl } from './helpers/testDb';
import { circuitBreakerRule } from '../src/policy/rules/circuitBreaker';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DB_URL           = testDatabaseUrl();

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-cb-001';
const APPROVER_ID    = 'approver-cb-001';
const ENC_KEY_HEX    = 'd'.repeat(64);
const AUDIT_KEY      = 'cb-audit-key-that-is-32-chars!!!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }

function makeApp() { return createApp(config, pool, catalog); }

beforeAll(async () => {
  process.env['DATABASE_URL']             = DB_URL;
  process.env['AGENT_ID']                 = AGENT_ID;
  process.env['AGENT_TOKEN']              = AGENT_TOKEN;
  process.env['APPROVER_ID']              = APPROVER_ID;
  process.env['APPROVER_TOKEN']           = APPROVER_TOKEN;
  process.env['AUDIT_HMAC_KEYS']          = `k1:${AUDIT_KEY}`;
  process.env['AUDIT_HMAC_ACTIVE_KEY_ID'] = 'k1';
  process.env['PAYLOAD_KEYS']             = `k1:${ENC_KEY_HEX}`;
  process.env['PAYLOAD_ACTIVE_KEY_ID']    = 'k1';
  process.env['REDACTION_HMAC_KEY']       = 'cb-redaction-key-that-is-32-chars';

  config  = loadConfig();
  pool    = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

describe('GET /circuit-breakers — auth', () => {
  it('returns 401 with no token', async () => {
    const res = await request(makeApp()).get('/circuit-breakers');
    expect(res.status).toBe(401);
  });

  it('returns 403 for agent token', async () => {
    const res = await request(makeApp()).get('/circuit-breakers').set(agentHeaders());
    expect(res.status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

describe('GET /circuit-breakers — results', () => {
  it('returns empty array when table has no rows', async () => {
    const res = await request(makeApp()).get('/circuit-breakers').set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.circuit_breakers).toEqual([]);
  });

  it('returns a non-tripped row correctly', async () => {
    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, error_count, tripped)
       VALUES ('test_read', 2, false)`,
    );

    const res = await request(makeApp()).get('/circuit-breakers').set(approverHeaders());
    expect(res.status).toBe(200);

    const row = (res.body.circuit_breakers as Array<Record<string, unknown>>)
      .find(r => r['tool_name'] === 'test_read');
    expect(row).toBeDefined();
    expect(row!['error_count']).toBe(2);
    expect(row!['tripped']).toBe(false);
    expect(row!['tripped_at']).toBeNull();
    expect(row!['reset_at']).toBeNull();
    expect(row!['last_error_at']).toBeNull();
  });

  it('returns a tripped row with reset_at and tripped_at', async () => {
    const trippedAt = new Date(Date.now() - 60_000).toISOString();
    const resetAt   = new Date(Date.now() + 240_000).toISOString();

    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, error_count, tripped, tripped_at, reset_at)
       VALUES ('test_write', 5, true, $1, $2)`,
      [trippedAt, resetAt],
    );

    const res = await request(makeApp()).get('/circuit-breakers').set(approverHeaders());
    expect(res.status).toBe(200);

    const row = (res.body.circuit_breakers as Array<Record<string, unknown>>)
      .find(r => r['tool_name'] === 'test_write');
    expect(row).toBeDefined();
    expect(row!['tripped']).toBe(true);
    expect(row!['tripped_at']).not.toBeNull();
    expect(row!['reset_at']).not.toBeNull();
  });

  it('returns multiple rows sorted by tool_name', async () => {
    await pool.query(`DELETE FROM circuit_breaker`);
    await pool.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped) VALUES ('write_tool', 0, false)`);
    await pool.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped) VALUES ('destructive_tool', 0, false)`);
    await pool.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped) VALUES ('read_tool', 0, false)`);

    const res = await request(makeApp()).get('/circuit-breakers').set(approverHeaders());
    expect(res.status).toBe(200);
    const names = (res.body.circuit_breakers as Array<{ tool_name: string }>).map(r => r.tool_name);
    expect(names).toEqual(['destructive_tool', 'read_tool', 'write_tool']);
  });

  it('lists only the catalog\'s tools: 100k rows under other names (the database login can add them) are left out', async () => {
    await pool.query(`DELETE FROM circuit_breaker`);
    await pool.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped) VALUES ('read_tool', 1, false)`);
    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, error_count, tripped) SELECT 'junk-' || g, 0, false FROM generate_series(1, 100000) g`);
    const t0 = performance.now();
    const res = await request(makeApp()).get('/circuit-breakers').set(approverHeaders());
    const ms = performance.now() - t0;
    expect(res.status).toBe(200);
    expect((res.body.circuit_breakers as Array<{ tool_name: string }>).map(r => r.tool_name)).toEqual(['read_tool']);
    expect(ms).toBeLessThan(1000); // fad9bdf: all 100,001 rows in one answer
    await pool.query(`DELETE FROM circuit_breaker`);
  });
});

// ---------------------------------------------------------------------------
// `tripped` is the gateway's rule, not the row's flag (b64684d returned the flag)
// ---------------------------------------------------------------------------

describe('GET /circuit-breakers — tripped is what the policy and the executor apply', () => {
  const CASES = [
    // [tool, tripped_at, reset_at, expected tripped, expected trip_ignored]
    { tool: 'test_write', trippedAt: `clock_timestamp() - interval '1 minute'`, resetAt: `clock_timestamp() + interval '4 minutes'`, tripped: true, ignored: false },
    { tool: 'test_read', trippedAt: `clock_timestamp() - interval '10 minutes'`, resetAt: `clock_timestamp() - interval '5 minutes'`, tripped: false, ignored: false },
    // Further ahead than CIRCUIT_BREAKER_RESET_SECONDS: not the gateway's, ignored by the policy and the executor.
    { tool: 'write_tool', trippedAt: 'clock_timestamp()', resetAt: `clock_timestamp() + interval '23 hours'`, tripped: false, ignored: true },
    { tool: 'read_tool', trippedAt: null, resetAt: null, tripped: false, ignored: false },
  ] as const;

  beforeAll(async () => {
    expect(config.circuitBreakerResetSecs).toBe(300);
    await pool.query('DELETE FROM circuit_breaker');
    for (const c of CASES) {
      await pool.query(
        `INSERT INTO circuit_breaker (tool_name, error_count, last_error_at, tripped, tripped_at, reset_at)
         VALUES ($1, 5, clock_timestamp(), $2, ${c.trippedAt ?? 'NULL'}, ${c.resetAt ?? 'NULL'})`,
        [c.tool, c.trippedAt !== null]);
    }
  });
  afterAll(async () => { await pool.query('DELETE FROM circuit_breaker'); });

  it.each(CASES)('$tool: tripped $tripped, trip_ignored $ignored, the same as the policy rule', async c => {
    const res = await request(makeApp()).get('/circuit-breakers').set(approverHeaders());
    expect(res.status).toBe(200);
    const row = (res.body.circuit_breakers as Array<Record<string, unknown>>).find(r => r['tool_name'] === c.tool);
    expect(row).toMatchObject({ tripped: c.tripped, trip_ignored: c.ignored });
    const client = await pool.connect();
    try {
      const v = await circuitBreakerRule(client, c.tool, null, config.circuitBreakerResetSecs);
      expect(v.outcome === 'block').toBe(c.tripped);
    } finally { client.release(); }
  });
});
