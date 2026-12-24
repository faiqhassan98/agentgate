import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { ToolCatalog } from '../src/tools/registry';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DB_URL           = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-catalog-001';
const APPROVER_ID    = 'approver-catalog-001';
const ENC_KEY_HEX    = 'e'.repeat(64);
const AUDIT_KEY      = 'catalog-audit-key-that-is-32chr!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;
let catalogVersion: string;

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
  process.env['REDACTION_HMAC_KEY']       = 'catalog-redaction-key-32-chars!!';

  config = loadConfig();
  pool   = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);

  const result = loadCatalog(FIXTURES_CATALOG);
  catalog        = result.catalog;
  catalogVersion = result.version;
  // Inject the catalog version into config so the app serves it.
  config.catalogVersion = catalogVersion;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

describe('GET /catalog — auth', () => {
  it('returns 401 with no token', async () => {
    const res = await request(makeApp()).get('/catalog');
    expect(res.status).toBe(401);
  });

  it('returns 200 for agent token with only name, action_class and schema per tool', async () => {
    const res = await request(makeApp()).get('/catalog').set(agentHeaders());
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(Object.keys(res.body)).toEqual(['tools']);

    const tools = res.body.tools as Array<Record<string, unknown>>;
    expect(tools.map(t => t['name'])).toEqual(expect.arrayContaining(['test_read', 'test_write', 'test_destructive']));
    for (const tool of tools) {
      expect(Object.keys(tool).sort()).toEqual(['action_class', 'name', 'schema']);
      expect(['read', 'write', 'destructive']).toContain(tool['action_class']);
      expect(typeof tool['schema']).toBe('object');
    }
  });

  it('approver response is unchanged: catalog_version plus name, action_class, risk_tier, schema', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    expect(Object.keys(res.body).sort()).toEqual(['catalog_version', 'tools']);
    for (const tool of res.body.tools as Array<Record<string, unknown>>) {
      expect(Object.keys(tool).sort()).toEqual(['action_class', 'name', 'risk_tier', 'schema']);
    }
  });

  it('returns 200 for approver token', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    expect(res.status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// Content
// ---------------------------------------------------------------------------

describe('GET /catalog — content', () => {
  it('returns catalog_version matching the loaded catalog', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.catalog_version).toBe(catalogVersion);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('returns all tools registered in the catalog', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    expect(res.status).toBe(200);

    const tools = res.body.tools as Array<Record<string, unknown>>;
    const names = tools.map(t => t['name']);

    // All tools from the fixtures file must be present.
    expect(names).toContain('test_read');
    expect(names).toContain('test_write');
    expect(names).toContain('test_destructive');
  });

  it('returns name, action_class, risk_tier, schema for each tool', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    const tools = res.body.tools as Array<Record<string, unknown>>;

    for (const tool of tools) {
      expect(typeof tool['name']).toBe('string');
      expect(['read', 'write', 'destructive']).toContain(tool['action_class']);
      expect([1, 2, 3]).toContain(tool['risk_tier']);
      expect(tool['schema']).toBeDefined();
      expect(typeof tool['schema']).toBe('object');
    }
  });

  it('does NOT expose resourceAllowlist in any tool', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    const tools = res.body.tools as Array<Record<string, unknown>>;
    for (const tool of tools) {
      expect('resourceAllowlist' in tool).toBe(false);
    }
  });

  it('does NOT expose piiAllowed in any tool', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    const tools = res.body.tools as Array<Record<string, unknown>>;
    for (const tool of tools) {
      expect('piiAllowed' in tool).toBe(false);
    }
  });

  it('does NOT expose auditPlainFields in any tool', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    const tools = res.body.tools as Array<Record<string, unknown>>;
    for (const tool of tools) {
      expect('auditPlainFields' in tool).toBe(false);
    }
  });

  it('does NOT expose resourceField or resourceKey in any tool', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    const tools = res.body.tools as Array<Record<string, unknown>>;
    for (const tool of tools) {
      expect('resourceField' in tool).toBe(false);
      expect('resourceKey' in tool).toBe(false);
    }
  });

  it('schema includes the JSON Schema for a known tool (test_write)', async () => {
    const res = await request(makeApp()).get('/catalog').set(approverHeaders());
    const tools = res.body.tools as Array<Record<string, unknown>>;
    const testWrite = tools.find(t => t['name'] === 'test_write');
    expect(testWrite).toBeDefined();
    const schema = testWrite!['schema'] as Record<string, unknown>;
    expect(schema['type']).toBe('object');
    expect(schema['additionalProperties']).toBe(false);
    expect(schema['properties']).toBeDefined();
  });
});
