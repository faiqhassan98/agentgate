/**
 * Integration tests for the Slack approval connector.
 * Tests run against the real Postgres container (via resetAndMigrate).
 * @group integration
 */
import { createHmac } from 'node:crypto';
import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { adminSeed } from './helpers/adminSeed';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const DB_URL       = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const AGENT_TOKEN  = 'agent-token-that-is-32-chars-min';
const AGENT_ID     = 'agent-001';
const APPROVER_ID  = 'approver-001';
const APPROVER_TOKEN = 'approver-token-is-32-chars-min!!';
const ENC_KEY_HEX  = 'a'.repeat(64);
const AUDIT_KEY    = 'test-audit-key-that-is-32-chars!!';

const SLACK_SECRET  = 'test-slack-signing-secret-1234567890';
const SLACK_CHANNEL = 'C01234567';
const SLACK_USER_ID = 'U12345';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function uniqueKey() { return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

const SEED_TOOL        = 'test_write';
const SEED_PAYLOAD_OBJ = { seeded: true } as const;

async function seedPendingRun(actorId = AGENT_ID): Promise<{ id: string; correlationId: string; hash: string }> {
  const idemKey  = uniqueKey();
  const catalogVersion = null;
  const ttlAt    = new Date(Date.now() + 5 * 60 * 1000);
  const aad      = makeAad(actorId, idemKey, SEED_TOOL, catalogVersion);
  const hash     = bindingHash(SEED_TOOL, catalogVersion, SEED_PAYLOAD_OBJ);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, JSON.stringify(SEED_PAYLOAD_OBJ), aad);
  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'pending_approval', 2, $8, $9)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), SEED_TOOL, actorId, hash, encrypted, payloadKeyId, ttlAt, catalogVersion],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id, hash };
}

/** Build a valid Slack interactive payload body */
function makeSlackBody(correlationId: string, actionId: 'approve' | 'reject', slackUserId = SLACK_USER_ID, messageTs = '1234567890.123'): string {
  const payload = {
    type: 'block_actions',
    user: { id: slackUserId },
    actions: [{ action_id: actionId, value: correlationId }],
    message: { ts: messageTs },
  };
  return `payload=${encodeURIComponent(JSON.stringify(payload))}`;
}

/** Compute a valid Slack HMAC-SHA256 signature */
function signBody(body: string, timestamp: number, secret = SLACK_SECRET): string {
  return `v0=${createHmac('sha256', secret).update(`v0:${timestamp}:${body}`).digest('hex')}`;
}

/** Returns headers for a valid Slack request */
function slackHeaders(body: string, nowSecs = Math.floor(Date.now() / 1000), secret = SLACK_SECRET) {
  return {
    'Content-Type': 'application/x-www-form-urlencoded',
    'x-slack-request-timestamp': String(nowSecs),
    'x-slack-signature': signBody(body, nowSecs, secret),
  };
}

function makeApp() {
  return createApp(config, pool, catalog, escalatePolicy);
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------
beforeAll(async () => {
  process.env.DATABASE_URL              = DB_URL;
  process.env.AGENT_ID                  = AGENT_ID;
  process.env.AGENT_TOKEN               = AGENT_TOKEN;
  process.env.APPROVER_ID               = APPROVER_ID;
  process.env.APPROVER_TOKEN            = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS           = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
  process.env.PAYLOAD_KEYS              = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID     = 'k1';
  process.env.REDACTION_HMAC_KEY        = 'slack-int-redaction-key-32-chars!!';
  process.env.EXECUTOR_ENABLED          = 'false';
  process.env.SLACK_CONNECTOR_ENABLED   = 'true';
  process.env.SLACK_SIGNING_SECRET      = SLACK_SECRET;
  process.env.SLACK_BOT_TOKEN           = 'xoxb-test-placeholder';
  process.env.SLACK_NOTIFICATION_CHANNEL_ID = SLACK_CHANNEL;
  process.env.SLACK_APPROVER_MAP        = `${SLACK_USER_ID}:${APPROVER_ID}`;

  config  = loadConfig();
  pool    = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// Test 1: valid approve (env mode)
// ---------------------------------------------------------------------------
it('POST /slack/interactive approve → 200, run state = approved', async () => {
  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'approve');
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res.status).toBe(200);
  expect(res.body.text).toContain('approved');

  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]?.current_state).toBe('approved');
});

// ---------------------------------------------------------------------------
// Test 2: valid reject (env mode)
// ---------------------------------------------------------------------------
it('POST /slack/interactive reject → 200, run state = rejected', async () => {
  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'reject');
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res.status).toBe(200);
  expect(res.body.text).toContain('rejected');

  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]?.current_state).toBe('rejected');
});

// ---------------------------------------------------------------------------
// Test 3: invalid HMAC signature → 401
// ---------------------------------------------------------------------------
it('POST /slack/interactive with wrong HMAC → 401', async () => {
  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'approve');
  const now = Math.floor(Date.now() / 1000);
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set({
      'Content-Type': 'application/x-www-form-urlencoded',
      'x-slack-request-timestamp': String(now),
      'x-slack-signature': 'v0=' + 'a'.repeat(64),
    })
    .send(body);
  expect(res.status).toBe(401);
  expect(res.body.error).toBe('INVALID_SLACK_SIGNATURE');
});

// ---------------------------------------------------------------------------
// Test 4: timestamp replay (> 300s old) → 401
// ---------------------------------------------------------------------------
it('POST /slack/interactive with stale timestamp → 401', async () => {
  const { correlationId } = await seedPendingRun();
  const staleTs = Math.floor(Date.now() / 1000) - 400;
  const body = makeSlackBody(correlationId, 'approve');
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set({
      'Content-Type': 'application/x-www-form-urlencoded',
      'x-slack-request-timestamp': String(staleTs),
      'x-slack-signature': signBody(body, staleTs),
    })
    .send(body);
  expect(res.status).toBe(401);
  expect(res.body.error).toBe('INVALID_SLACK_SIGNATURE');
});

// ---------------------------------------------------------------------------
// Test 5: unmapped Slack user → 200 "not authorised"
// ---------------------------------------------------------------------------
it('POST /slack/interactive with unmapped Slack user → 200 not authorised', async () => {
  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'approve', 'UUNKNOWN');
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res.status).toBe(200);
  expect(res.body.text).toMatch(/not authorised/i);

  // Run state must remain pending_approval (no approval occurred).
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]?.current_state).toBe('pending_approval');
});

// ---------------------------------------------------------------------------
// Test 6a: machine.ts backstop — env mode, same identity is actor and approver
// (Slack layer passes, machine.ts catches self-approval)
// ---------------------------------------------------------------------------
it('POST /slack/interactive approve when actor = approver → 200 self-approval forbidden (machine backstop)', async () => {
  // Seed a run where actor_id equals the env-mode approver ID.
  const { correlationId } = await seedPendingRun(APPROVER_ID);
  const body = makeSlackBody(correlationId, 'approve');
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res.status).toBe(200);
  expect(res.body.text).toMatch(/self-approval/i);

  // Run must still be pending_approval (approval was blocked).
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]?.current_state).toBe('pending_approval');
});

// ---------------------------------------------------------------------------
// Test 6b: Slack-layer guard — env mode, mapped identity ≠ config.approverId
// (Independent from machine.ts backstop)
// ---------------------------------------------------------------------------
it('POST /slack/interactive when mapped identity ≠ config.approverId → 200 not authorised (Slack-layer guard)', async () => {
  // Add a second Slack user mapped to a non-approver identity ID.
  const otherUserId = 'UOTHER01';
  const cfgWithOther = loadConfig();
  // Override approverMap to include a user mapped to a non-approver id.
  (cfgWithOther.slack!.approverMap as Map<string, string>).set(otherUserId, 'some-other-id');

  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'approve', otherUserId);
  // Use a fresh app with the modified config.
  const app = createApp(cfgWithOther, pool, catalog, escalatePolicy);
  const res = await request(app)
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res.status).toBe(200);
  expect(res.body.text).toMatch(/not authorised/i);

  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]?.current_state).toBe('pending_approval');
});

// ---------------------------------------------------------------------------
// Db-mode tests — independent describe block with db-mode config
// ---------------------------------------------------------------------------
describe('db mode identity validation', () => {
  let dbConfig: GatewayConfig;
  let dbPool: Pool;

  const DB_MODE_AUDIT_KEY = 'db-mode-audit-key-that-is-32chars!';
  const DB_AGENT_ID           = 'db-agent-001';
  const DB_APPROVER_ID        = 'db-approver-001';
  const DB_DISABLED_APPROVER  = 'db-approver-disabled';
  const DB_PEPPER             = 'db-mode-token-pepper-32-chars-min!';
  const SLACK_DB_USER         = 'UDB0001';
  const SLACK_DB_BAD_USER     = 'UDB0002';
  const SLACK_DB_DISABLED_USER = 'UDB0003';

  beforeAll(async () => {
    // Reset env to db mode.
    process.env.IDENTITY_TABLE_MODE       = 'db';
    process.env.TOKEN_HMAC_PEPPER         = DB_PEPPER;
    process.env.AUDIT_HMAC_KEYS           = `k1:${DB_MODE_AUDIT_KEY}`;
    process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
    process.env.REDACTION_HMAC_KEY        = 'db-redaction-key-that-is-32-chars!';
    process.env.SLACK_APPROVER_MAP        = `${SLACK_DB_USER}:${DB_APPROVER_ID},${SLACK_DB_BAD_USER}:${DB_AGENT_ID},${SLACK_DB_DISABLED_USER}:${DB_DISABLED_APPROVER}`;
    // db mode must NOT have env-mode vars set.
    delete process.env.AGENT_ID;
    delete process.env.AGENT_TOKEN;
    delete process.env.APPROVER_ID;
    delete process.env.APPROVER_TOKEN;

    dbConfig = loadConfig();
    dbPool   = new Pool({ connectionString: DB_URL });

    // Seed identities with distinct token_hash values (unique constraint).
    // DB_DISABLED_APPROVER is seeded already disabled — the DB trigger prevents re-enabling,
    // so we use a dedicated identity for the disabled_at test rather than toggling it.
    await adminSeed(dbPool,
      `INSERT INTO identities (id, role, token_hash, display_name, disabled_at)
       VALUES
         ($1, 'approver', decode(repeat('aa', 32), 'hex'), 'DB Approver',         NULL),
         ($2, 'agent',    decode(repeat('bb', 32), 'hex'), 'DB Agent',             NULL),
         ($3, 'approver', decode(repeat('cc', 32), 'hex'), 'DB Disabled Approver', clock_timestamp())
       ON CONFLICT (id) DO NOTHING`,
      [DB_APPROVER_ID, DB_AGENT_ID, DB_DISABLED_APPROVER],
    );
  });

  afterAll(async () => {
    // Restore env to env mode for other test suites (not strictly necessary since Jest
    // runs each file in its own process, but tidy to do).
    delete process.env.IDENTITY_TABLE_MODE;
    delete process.env.TOKEN_HMAC_PEPPER;
    await dbPool.end();
  });

  async function seedDbPendingRun(): Promise<{ correlationId: string }> {
    const idemKey  = uniqueKey();
    const hash     = bindingHash(SEED_TOOL, null, SEED_PAYLOAD_OBJ);
    const aad      = makeAad(DB_AGENT_ID, idemKey, SEED_TOOL, null);
    const { ciphertext: enc, keyId } = encryptPayload(dbConfig.payloadKeys, JSON.stringify(SEED_PAYLOAD_OBJ), aad);
    const ttlAt = new Date(Date.now() + 5 * 60 * 1000);
    const { rows } = await dbPool.query<{ correlation_id: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
       VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'pending_approval', 2, $8, NULL)
       RETURNING correlation_id`,
      [idemKey, randomUUID(), SEED_TOOL, DB_AGENT_ID, hash, enc, keyId, ttlAt],
    );
    return { correlationId: rows[0]!.correlation_id };
  }

  // Test 7: db mode, identity with wrong role (agent instead of approver)
  it('db-mode: identity with role=agent → 200 not authorised (role check)', async () => {
    const { correlationId } = await seedDbPendingRun();
    const body = makeSlackBody(correlationId, 'approve', SLACK_DB_BAD_USER);
    const app = createApp(dbConfig, dbPool, catalog, escalatePolicy);
    const res = await request(app)
      .post('/slack/interactive')
      .set(slackHeaders(body))
      .send(body);
    expect(res.status).toBe(200);
    expect(res.body.text).toMatch(/not authorised/i);

    const { rows } = await dbPool.query<{ current_state: string }>(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1',
      [correlationId],
    );
    expect(rows[0]?.current_state).toBe('pending_approval');
  });

  // Test 8: db mode, identity is disabled (disabled_at IS NOT NULL)
  // Uses DB_DISABLED_APPROVER which was seeded already-disabled; the DB trigger prevents
  // re-enabling, so we use a dedicated identity here.
  it('db-mode: identity with disabled_at set → 200 not authorised (disabled check)', async () => {
    const { correlationId } = await seedDbPendingRun();
    const body = makeSlackBody(correlationId, 'approve', SLACK_DB_DISABLED_USER);
    const app = createApp(dbConfig, dbPool, catalog, escalatePolicy);
    const res = await request(app)
      .post('/slack/interactive')
      .set(slackHeaders(body))
      .send(body);
    expect(res.status).toBe(200);
    expect(res.body.text).toMatch(/not authorised/i);

    const { rows } = await dbPool.query<{ current_state: string }>(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1',
      [correlationId],
    );
    expect(rows[0]?.current_state).toBe('pending_approval');
  });

  // Confirm: db-mode happy path approve works (via=slack shows in audit event)
  it('db-mode: valid approve → state=approved, audit event metadata has via=slack', async () => {
    const { correlationId } = await seedDbPendingRun();
    const body = makeSlackBody(correlationId, 'approve', SLACK_DB_USER);
    const app = createApp(dbConfig, dbPool, catalog, escalatePolicy);
    const res = await request(app)
      .post('/slack/interactive')
      .set(slackHeaders(body))
      .send(body);
    expect(res.status).toBe(200);
    expect(res.body.text).toContain('approved');

    const { rows } = await dbPool.query<{ current_state: string }>(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1',
      [correlationId],
    );
    expect(rows[0]?.current_state).toBe('approved');

    // Verify via:slack is in the audit event metadata.
    const { rows: auditRows } = await dbPool.query<{ metadata: { via?: string } }>(
      `SELECT ae.metadata FROM audit_events ae
       JOIN action_runs ar ON ar.id = ae.action_run_id
       WHERE ar.correlation_id = $1 AND ae.event_type = 'approved'`,
      [correlationId],
    );
    expect(auditRows[0]?.metadata?.via).toBe('slack');
  });
});
