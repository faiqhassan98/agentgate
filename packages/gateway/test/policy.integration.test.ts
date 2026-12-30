import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { ReasonCode } from '../src/errors/codes';
import { READ_RATE_CAP } from '../src/policy/limits';
import type { PolicyFn } from '../src/routes/actions';
import { testDatabaseUrl } from './helpers/testDb';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const DB_URL = testDatabaseUrl();

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'policy-test-agent';
const APPROVER_ID    = 'policy-test-approver';
const ENC_KEY_HEX    = 'b'.repeat(64);
const AUDIT_KEY      = 'policy-audit-key-that-is-32-chars';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders() {
  return { Authorization: `Bearer ${AGENT_TOKEN}` };
}

function uniqueKey() {
  return `pol-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

beforeAll(async () => {
  process.env.DATABASE_URL   = DB_URL;
  process.env.AGENT_ID       = AGENT_ID;
  process.env.AGENT_TOKEN    = AGENT_TOKEN;
  process.env.APPROVER_ID    = APPROVER_ID;
  process.env.APPROVER_TOKEN = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'policy-redaction-key-32-chars!!!';
  // Raise in-flight limit so concurrent policy tests are not throttled.
  process.env.DB_POOL_MAX = '200';
  process.env.MAX_INFLIGHT_PER_ACTOR = '50';

  config = loadConfig();
  pool   = new Pool({ connectionString: DB_URL });

  await resetAndMigrate(pool);

  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => {
  await pool.end();
});

// ---------------------------------------------------------------------------
// Circuit breaker rule (DB)
// ---------------------------------------------------------------------------
describe('circuitBreakerRule (integration)', () => {
  it('no circuit_breaker row → not blocked', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' } });
    expect(res.body.status).not.toBe('blocked');
    expect(res.body.reason).not.toBe(ReasonCode.BLOCKED_CIRCUIT_OPEN);
  });

  it('tripped=true with NULL reset_at: refused by the database (migration 030); a trip ending beyond the reset time is ignored', async () => {
    // Before 030 a trip with no end blocked the tool for good (the database login can write this table).
    await expect(pool.query(
      `INSERT INTO circuit_breaker (tool_name, tripped, reset_at) VALUES ('cb_test_tool', true, NULL)`,
    )).rejects.toThrow(/chk_circuit_breaker_tripped_reset/);
    // Within the database's one-day bound, but longer than this gateway's CIRCUIT_BREAKER_RESET_SECONDS: not the gateway's trip.
    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, tripped, reset_at) VALUES ('cb_test_tool', true, clock_timestamp() + interval '23 hours')
       ON CONFLICT (tool_name) DO UPDATE SET tripped = true, reset_at = clock_timestamp() + interval '23 hours'`,
    );
    catalog.register('cb_test_tool', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    });
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'cb_test_tool', payload: {} });
    expect(res.status).toBe(200);
    expect(res.body.status).not.toBe('blocked');
  });

  it('tripped=true with future reset_at → block', async () => {
    const future = new Date(Date.now() + 60_000).toISOString();
    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, tripped, reset_at) VALUES ('cb_future_tool', true, $1)
       ON CONFLICT (tool_name) DO UPDATE SET tripped = true, reset_at = $1`,
      [future],
    );
    catalog.register('cb_future_tool', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    });
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'cb_future_tool', payload: {} });
    expect(res.body.status).toBe('blocked');
    expect(res.body.reason).toBe(ReasonCode.BLOCKED_CIRCUIT_OPEN);
  });

  it('tripped=true with past reset_at → allow (auto-reset)', async () => {
    const past = new Date(Date.now() - 60_000).toISOString();
    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, tripped, reset_at) VALUES ('cb_past_tool', true, $1)
       ON CONFLICT (tool_name) DO UPDATE SET tripped = true, reset_at = $1`,
      [past],
    );
    catalog.register('cb_past_tool', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    });
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'cb_past_tool', payload: {} });
    expect(res.body.status).not.toBe('blocked');
  });

  it('tripped=false → allow', async () => {
    await pool.query(
      `INSERT INTO circuit_breaker (tool_name, tripped) VALUES ('cb_ok_tool', false)
       ON CONFLICT (tool_name) DO UPDATE SET tripped = false`,
    );
    catalog.register('cb_ok_tool', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    });
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'cb_ok_tool', payload: {} });
    expect(res.body.status).not.toBe('blocked');
  });
});

// ---------------------------------------------------------------------------
// Schema validation (rule 3)
// ---------------------------------------------------------------------------
describe('parameterSchemaRule (integration)', () => {
  it('invalid payload → 200 blocked BLOCKED_SCHEMA_INVALID', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'write_tool', payload: { extra: true } });
    expect(res.body.status).toBe('blocked');
    expect(res.body.reason).toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);
  });

  it('valid payload → not blocked by schema', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'hello' } });
    expect(res.body.reason).not.toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);
  });
});

// ---------------------------------------------------------------------------
// Resource allowlist (rule 4)
// ---------------------------------------------------------------------------
describe('resourceAllowlistRule (integration)', () => {
  it('disallowed repo → blocked BLOCKED_RESOURCE_NOT_ALLOWED', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'resource_check_tool', payload: { repo: 'org-other' } });
    expect(res.body.status).toBe('blocked');
    expect(res.body.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
  });
  it('allowed repo → not blocked', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'resource_check_tool', payload: { repo: 'org-allowed' } });
    expect(res.body.reason).not.toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
  });
});

// ---------------------------------------------------------------------------
// Rate cap (rule 6)
// ---------------------------------------------------------------------------
describe('rateCapRule (integration)', () => {
  async function currentWindow(): Promise<Date> {
    const { rows } = await pool.query<{ window_start: Date }>(
      `SELECT DATE_TRUNC('minute', clock_timestamp()) AS window_start`,
    );
    return rows[0]!.window_start;
  }

  it(`over read cap (${READ_RATE_CAP}/min) → escalate ESCALATED_RATE_CAP`, async () => {
    catalog.register('rate_read_tool', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', properties: { n: { type: 'number' } }, additionalProperties: false, maxProperties: 1 },
    });
    await pool.query(
      `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
       VALUES ($1, 'rate_read_tool', $2, $3)
       ON CONFLICT (actor_id, tool_name, window_start) DO UPDATE SET action_count = $3`,
      [AGENT_ID, await currentWindow(), READ_RATE_CAP],
    );

    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'rate_read_tool', payload: { n: 1 } });
    // A read is normally auto-allowed; over the cap it escalates to approval.
    expect(res.status).toBe(202);
    const { rows } = await pool.query(
      `SELECT ae.metadata FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
       WHERE ar.correlation_id = $1 AND ae.event_type = 'escalated'`,
      [res.body.correlation_id],
    );
    const verdicts = rows[0]!.metadata.policy as Array<{ rule: string; reason?: string }>;
    expect(verdicts.find(v => v.rule === 'rateCap')?.reason).toBe(ReasonCode.ESCALATED_RATE_CAP);
  });

  it('write tools have no rate cap: no escalate from rateCap and no rate_cap row', async () => {
    catalog.register('rate_write_tool', {
      actionClass: 'write', riskTier: 2,
      schema: { type: 'object', properties: { n: { type: 'number' } }, additionalProperties: false, maxProperties: 1 },
    });
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'rate_write_tool', payload: { n: 1 } });
    expect(res.status).toBe(202);
    const { rows } = await pool.query(
      `SELECT ae.metadata FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
       WHERE ar.correlation_id = $1 AND ae.event_type = 'escalated'`,
      [res.body.correlation_id],
    );
    const verdicts = rows[0]!.metadata.policy as Array<{ rule: string; outcome: string }>;
    expect(verdicts.find(v => v.rule === 'rateCap')?.outcome).toBe('allow');
    const { rows: rc } = await pool.query(
      `SELECT 1 FROM rate_cap WHERE actor_id = $1 AND tool_name = 'rate_write_tool'`, [AGENT_ID],
    );
    expect(rc).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Escalation cap (rule 5) — concurrency test
// ---------------------------------------------------------------------------
describe('escalationCapRule — concurrent requests', () => {
  it('15 parallel escalating write requests: exactly 10 escalated, 5 BLOCKED_ESCALATION_CAP', async () => {
    // Fresh actor so there's no history
    const actorToken = 'escalation-cap-test-token-012345';
    const actorId = 'esc-cap-actor';
    process.env.AGENT_TOKEN = actorToken;
    process.env.AGENT_ID = actorId;
    const capConfig = loadConfig();
    process.env.AGENT_TOKEN = AGENT_TOKEN;
    process.env.AGENT_ID = AGENT_ID;

    catalog.register('esc_write', {
      actionClass: 'write', riskTier: 2,
      schema: { type: 'object', properties: { i: { type: 'number' } }, additionalProperties: false, maxProperties: 1 },
    });

    const app = createApp(capConfig, pool, catalog);

    const results = await Promise.all(
      Array.from({ length: 15 }, (_, i) =>
        request(app)
          .post('/actions')
          .set({ Authorization: `Bearer ${actorToken}` })
          .send({ idempotency_key: uniqueKey(), tool_name: 'esc_write', payload: { i } }),
      ),
    );

    const escalated = results.filter(r =>
      r.status === 202 || (r.status === 200 && r.body.status === 'pending_approval'),
    );
    const blocked = results.filter(r =>
      r.status === 200 && r.body.status === 'blocked' &&
      r.body.reason === ReasonCode.BLOCKED_ESCALATION_CAP,
    );

    expect(escalated.length).toBe(10);
    expect(blocked.length).toBe(5);
  }, 15_000);
});

// ---------------------------------------------------------------------------
// advisory_signal validation (route-level)
// ---------------------------------------------------------------------------
describe('advisory_signal validation', () => {
  it('invalid advisory_signal (NaN confidence) → 400', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: NaN },
    });
    expect(res.status).toBe(400);
    expect(res.body.field).toContain('advisory_signal');
  });

  it('Infinity confidence → 400', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: Infinity },
    });
    expect(res.status).toBe(400);
  });

  it('confidence -0.1 → 400', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: -0.1 },
    });
    expect(res.status).toBe(400);
  });

  it('confidence 1.1 → 400', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: 1.1 },
    });
    expect(res.status).toBe(400);
  });

  it('confidence is a string → 400', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: 'high' },
    });
    expect(res.status).toBe(400);
  });

  it('missing confidence field → 400', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: {},
    });
    expect(res.status).toBe(400);
  });

  it('valid confidence 0.9 → accepted (not 400)', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: 0.9 },
    });
    expect(res.status).not.toBe(400);
  });

  it('low confidence 0.3 causes escalation', async () => {
    const app = createApp(config, pool, catalog);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
      advisory_signal: { confidence: 0.3 },
    });
    // read + low advisory → escalated
    expect(res.status).toBe(202);
    expect(res.body.status).toBe('pending_approval');
  });

  it('advisory_signal absent → no escalation from advisory', async () => {
    const allowPolicy: PolicyFn = async () => ({
      event: { type: 'policy_allow' },
      verdicts: [{ rule: 'test', outcome: 'allow' }],
    });
    const app = createApp(config, pool, catalog, allowPolicy);
    const res = await request(app).post('/actions').set(agentHeaders()).send({
      idempotency_key: uniqueKey(), tool_name: 'read_tool', payload: { q: 'x' },
    });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('executing');
  });
});

// ---------------------------------------------------------------------------
// Policy verdicts stored in audit metadata
// ---------------------------------------------------------------------------
describe('policy verdicts in audit metadata', () => {
  it('audit event for escalated run contains policy verdicts array', async () => {
    const app = createApp(config, pool, catalog);
    await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'write_tool', payload: { v: 1 } });

    const { rows } = await pool.query(
      `SELECT metadata FROM audit_events WHERE event_type = 'escalated' ORDER BY seq_no DESC LIMIT 1`,
    );
    expect(rows[0]).toBeDefined();
    expect(Array.isArray(rows[0].metadata.policy)).toBe(true);
    expect(rows[0].metadata.policy.length).toBeGreaterThan(0);
  });
});
