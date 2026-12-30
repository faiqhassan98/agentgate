/**
 * Integration tests for the Slack approval connector.
 * Tests run against the real Postgres container (via resetAndMigrate).
 * @group integration
 */
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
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
import { adminSeed } from './helpers/adminSeed';
import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { testDatabaseUrl } from './helpers/testDb';
import { executeRun, seedRun } from './helpers/seedRuns';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const DB_URL       = testDatabaseUrl();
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
let tmpDir: string;

const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function uniqueKey() { return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

const SEED_TOOL        = 'test_write';
const SEED_PAYLOAD_OBJ = { seeded: true } as const;

async function seedPendingRun(
  actorId = AGENT_ID,
  tool: { name: string; actionClass: 'write' | 'destructive'; payload: Record<string, unknown> } =
    { name: SEED_TOOL, actionClass: 'write', payload: SEED_PAYLOAD_OBJ },
): Promise<{ id: string; correlationId: string; hash: string }> {
  // A genuine proposal and escalation (migration 026: no run can be inserted pending).
  const r = await seedRun(pool, config, {
    state: 'pending_approval', toolName: tool.name, actionClass: tool.actionClass, riskTier: 2,
    actorId, idempotencyKey: uniqueKey(), payload: { ...tool.payload }, catalogVersion: null,
  });
  return { id: r.id, correlationId: r.correlationId, hash: r.hash };
}

/** Build a valid Slack interactive payload body */
function makeSlackBody(correlationId: string, actionId: 'approve' | 'reject' | 'open_ui', slackUserId = SLACK_USER_ID, messageTs = '1234567890.123'): string {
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
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }
function writeBundleFile(bundle: unknown): string {
  const f = join(tmpDir, `bundle-${randomUUID()}.json`);
  writeFileSync(f, JSON.stringify(bundle));
  return f;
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

  tmpDir = mkdtempSync(join(tmpdir(), 'slack-int-test-'));
  const { privateKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  process.env.RECEIPT_SIGNING_KEYS          = `rk1:${Buffer.from(privateKey as unknown as ArrayBuffer).toString('base64url')}`;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';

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
// Stage 2: Slack decisions are proven from the audit chain like the UI's
// ---------------------------------------------------------------------------
it.each(['approve', 'reject'] as const)('POST /slack/interactive %s on a run no proposal made (or one moved by UPDATE) → nothing decided, no receipt', async (action) => {
  // A row the database login could write: inserted as proposed, moved to pending, no audit events.
  const junk = await pool.query<{ correlation_id: string }>(
    `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES ($1, gen_random_uuid(), $2, 'write', $3, $4, 'proposed', 2, clock_timestamp() + interval '1 hour') RETURNING correlation_id`,
    [uniqueKey(), SEED_TOOL, AGENT_ID, 'c'.repeat(64)]);
  const junkId = junk.rows[0]!.correlation_id;
  await pool.query(`UPDATE action_runs SET current_state = 'pending_approval' WHERE correlation_id = $1`, [junkId]);
  // A genuine pending run moved to rejected with UPDATE.
  const moved = await seedPendingRun();
  await pool.query(`UPDATE action_runs SET current_state = 'rejected' WHERE correlation_id = $1`, [moved.correlationId]);

  for (const id of [junkId, moved.correlationId]) {
    const before = await stateOf(id);
    const body = makeSlackBody(id, action);
    const res = await request(makeApp()).post('/slack/interactive').set(slackHeaders(body)).send(body);
    expect(res.status).toBe(200);
    expect(res.body.text).toContain('could not be verified against the audit log');
    expect(await stateOf(id)).toBe(before);
    const { rows } = await pool.query('SELECT 1 FROM approval_receipts WHERE correlation_id = $1', [id]);
    expect(rows).toEqual([]);
  }
});

// ---------------------------------------------------------------------------
// Destructive actions cannot be approved from Slack
// ---------------------------------------------------------------------------
const DESTRUCTIVE = { name: 'test_destructive', actionClass: 'destructive' as const, payload: { d: 1 } };

async function stateOf(correlationId: string): Promise<string | undefined> {
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1', [correlationId],
  );
  return rows[0]?.current_state;
}

it('POST /slack/interactive approve on a destructive run → refused, run stays pending_approval, no approval audit', async () => {
  const { id, correlationId } = await seedPendingRun(AGENT_ID, DESTRUCTIVE);
  const body = makeSlackBody(correlationId, 'approve');
  const res = await request(makeApp()).post('/slack/interactive').set(slackHeaders(body)).send(body);

  expect(res.status).toBe(200);
  expect(res.body.text).toBe('Destructive actions can only be approved in the Pactra UI.');
  expect(await stateOf(correlationId)).toBe('pending_approval');
  const { rows } = await pool.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM audit_events WHERE action_run_id = $1 AND event_type = 'approved'`, [id],
  );
  expect(Number(rows[0]!.cnt)).toBe(0);
});

it('POST /slack/interactive reject on a destructive run → still allowed', async () => {
  const { correlationId } = await seedPendingRun(AGENT_ID, DESTRUCTIVE);
  const body = makeSlackBody(correlationId, 'reject');
  const res = await request(makeApp()).post('/slack/interactive').set(slackHeaders(body)).send(body);
  expect(res.status).toBe(200);
  expect(await stateOf(correlationId)).toBe('rejected');
});

it('POST /slack/interactive open_ui (link button) → 200 {} and no state change', async () => {
  const { correlationId } = await seedPendingRun(AGENT_ID, DESTRUCTIVE);
  const body = makeSlackBody(correlationId, 'open_ui');
  const res = await request(makeApp()).post('/slack/interactive').set(slackHeaders(body)).send(body);
  expect(res.status).toBe(200);
  expect(res.body).toEqual({});
  expect(await stateOf(correlationId)).toBe('pending_approval');
});

it('POST /slack/interactive open_ui with a bad signature → 401 (signature checked first)', async () => {
  const body = makeSlackBody(randomUUID(), 'open_ui');
  const res = await request(makeApp()).post('/slack/interactive')
    .set(slackHeaders(body, Math.floor(Date.now() / 1000), 'wrong-secret-wrong-secret-wrong!!'))
    .send(body);
  expect(res.status).toBe(401);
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
// Test 9: full happy-path — reject via Slack → evidence exports → runVerifyEvidence exits 0
// (via:slack visible in audit trail inside the bundle)
// ---------------------------------------------------------------------------
it('POST /slack/interactive reject → evidence bundle exports and runVerifyEvidence exits 0, via:slack in audit trail', async () => {
  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'reject');
  const res = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res.status).toBe(200);
  expect(res.body.text).toContain('rejected');

  // Wait for the async receipt write to complete.
  await new Promise(r => setTimeout(r, 150));

  // rejected is a terminal state — evidence endpoint is now accessible.
  const exportRes = await request(makeApp())
    .get(`/actions/${correlationId}/evidence`)
    .set(approverHeaders());
  expect(exportRes.status).toBe(200);

  // audit_events is the full chain window; filter to own events via run_seq_nos.
  type AuditEvent = { seq_no: number; event_type: string; meta: Record<string, unknown> | null };
  type BundleRun = { audit_events: AuditEvent[]; run_seq_nos: number[] };
  const bundle = exportRes.body as { runs: BundleRun[] };
  const run0 = bundle.runs[0]!;
  const ownEvents = run0.audit_events.filter(e => run0.run_seq_nos.includes(e.seq_no));
  const rejectedEvent = ownEvents.find(e => e.event_type === 'rejected');
  expect(rejectedEvent).toBeDefined();
  expect(rejectedEvent?.meta?.via).toBe('slack');

  // Bundle is signed with embedded keys; trustEmbedded lets the verifier use them.
  const bundleFile = writeBundleFile(exportRes.body);
  const result = runVerifyEvidence({ bundleFile, keyFile: null, trustEmbedded: true });
  expect(result.exitCode).toBe(0);
  const out = JSON.parse(result.output) as { ok: boolean; runs: number };
  expect(out.ok).toBe(true);
  expect(out.runs).toBe(1);
});

// ---------------------------------------------------------------------------
// Test 10: replay — second Slack button click on an already-resolved run → 200
// ---------------------------------------------------------------------------
it('POST /slack/interactive twice on same run → second click returns 200 (run already resolved)', async () => {
  const { correlationId } = await seedPendingRun();
  const body = makeSlackBody(correlationId, 'approve');

  const res1 = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res1.status).toBe(200);
  expect(res1.body.text).toContain('approved');

  // Replay the identical payload — the machine rejects the second transition.
  // Slack always receives 200; the text should indicate something went wrong.
  const res2 = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(body))
    .send(body);
  expect(res2.status).toBe(200);
  expect(typeof res2.body.text).toBe('string');
  // Run must remain in approved state — the second click had no effect.
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]?.current_state).toBe('approved');
});

// ---------------------------------------------------------------------------
// Test 11: parity — UI-approved and Slack-approved runs produce identical receipt
// schema; they differ only in the approved audit event's metadata.via field
// ---------------------------------------------------------------------------
it('UI-approved and Slack-approved runs produce identical receipt schema; differ only in metadata.via', async () => {
  // Run A: approve via the standard UI endpoint.
  const { correlationId: corrA, hash: hashA } = await seedPendingRun();
  const approveRes = await request(makeApp())
    .post(`/approval/${corrA}/approve`)
    .set(approverHeaders())
    .send({ binding_hash: hashA });
  expect(approveRes.status).toBe(200);
  await new Promise(r => setTimeout(r, 150));
  // Walk to executed (terminal) so the evidence endpoint is accessible.
  await executeRun(pool, config, corrA); // with its audit events: the chain is what reports the state

  // Run B: approve via Slack.
  const { correlationId: corrB } = await seedPendingRun();
  const bodyB = makeSlackBody(corrB, 'approve');
  const slackRes = await request(makeApp())
    .post('/slack/interactive')
    .set(slackHeaders(bodyB))
    .send(bodyB);
  expect(slackRes.status).toBe(200);
  expect(slackRes.body.text).toContain('approved');
  await new Promise(r => setTimeout(r, 150));
  await executeRun(pool, config, corrB); // with its audit events: the chain is what reports the state

  // Export both bundles.
  const expA = await request(makeApp()).get(`/actions/${corrA}/evidence`).set(approverHeaders());
  const expB = await request(makeApp()).get(`/actions/${corrB}/evidence`).set(approverHeaders());
  expect(expA.status).toBe(200);
  expect(expB.status).toBe(200);

  type AuditEvent = { seq_no: number; event_type: string; meta: Record<string, unknown> | null };
  type Run = { audit_events: AuditEvent[]; run_seq_nos: number[]; receipt: { receipt: Record<string, unknown> } | null };
  const runA = expA.body.runs[0] as Run;
  const runB = expB.body.runs[0] as Run;

  // audit_events is the full chain window (may include events from concurrent runs);
  // filter to this run's own events using run_seq_nos before searching by event_type.
  const ownEvtsA = runA.audit_events.filter(e => runA.run_seq_nos.includes(e.seq_no));
  const ownEvtsB = runB.audit_events.filter(e => runB.run_seq_nos.includes(e.seq_no));

  // Both runs have an 'approved' audit event.
  const evtA = ownEvtsA.find(e => e.event_type === 'approved');
  const evtB = ownEvtsB.find(e => e.event_type === 'approved');
  expect(evtA).toBeDefined();
  expect(evtB).toBeDefined();

  // The only metadata difference is via: UI route omits via; Slack route sets it.
  expect(evtA?.meta?.via).toBeUndefined();
  expect(evtB?.meta?.via).toBe('slack');

  // Both receipts are present, have the same schema (same field names), and decision=approved.
  expect(runA.receipt).not.toBeNull();
  expect(runB.receipt).not.toBeNull();
  const keysA = Object.keys(runA.receipt!.receipt).sort();
  const keysB = Object.keys(runB.receipt!.receipt).sort();
  expect(keysA).toEqual(keysB);
  expect(runA.receipt!.receipt['decision']).toBe('approved');
  expect(runB.receipt!.receipt['decision']).toBe('approved');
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
    const r = await seedRun(dbPool, dbConfig, {
      state: 'pending_approval', toolName: SEED_TOOL, actionClass: 'write', riskTier: 2,
      actorId: DB_AGENT_ID, idempotencyKey: uniqueKey(), payload: { ...SEED_PAYLOAD_OBJ }, catalogVersion: null,
    });
    return { correlationId: r.correlationId };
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
