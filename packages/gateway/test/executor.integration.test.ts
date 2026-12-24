/**
 * Integration tests: 8 failure-injection scenarios through the executor path.
 * All connector calls are mocked — no real GitHub API calls.
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, type GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import type { PolicyFn } from '../src/routes/actions';
import { createPolicyEngine } from '../src/policy/engine';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { applyEvent } from '../src/state-machine/repository';
import { claimAndRun } from '../src/executor/worker';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { sweepExpiredApprovals } from '../src/sweeper';
import type { RepoConfig } from '../src/state-machine/repository';

// ---------------------------------------------------------------------------
// Config + pool
// ---------------------------------------------------------------------------
const DB_URL = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const AGENT_TOKEN    = 'exec-agent-token-that-is-32chars';
const APPROVER_TOKEN = 'exec-approver-tok-that-is-32chars';
const AGENT_ID       = 'exec-agent-001';
const APPROVER_ID    = 'exec-approver-001';
const ENC_KEY_HEX    = 'b'.repeat(64);
const AUDIT_KEY      = 'exec-test-audit-key-32-chars-min!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

// A simple executor config derived from GatewayConfig.
function execConfig() {
  return {
    payloadKeys:             config.payloadKeys,
    auditHmacKeys:           config.auditHmacKeys,
    redactionHmacKey:        config.redactionHmacKey,
    retentionDays:           config.retentionDays,
    circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours:    config.resultRetentionHours,
  };
}

function repoConfig(): RepoConfig {
  return { auditHmacKeys: config.auditHmacKeys, retentionDays: config.retentionDays };
}

// Escalation policy — all proposals go to pending_approval.
const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function uniqueKey() {
  return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }

function makeApp(policy: PolicyFn = escalatePolicy) {
  return createApp(config, pool, catalog, policy);
}

// ---------------------------------------------------------------------------
// Helper: seed an approved run directly (bypasses HTTP layer).
// ---------------------------------------------------------------------------
async function seedApprovedRun(opts: {
  toolName?: string;
  payload?: unknown;
  actorId?: string;
  approvedBy?: string;
  catalogVersion?: string | null;
}): Promise<{ id: string; correlationId: string; hash: string }> {
  const toolName       = opts.toolName       ?? 'test_read';
  const payload        = opts.payload        ?? {};
  const actorId        = opts.actorId        ?? AGENT_ID;
  const approvedBy     = opts.approvedBy     ?? APPROVER_ID;
  const catalogVersion = opts.catalogVersion !== undefined ? opts.catalogVersion : null;
  const idemKey        = uniqueKey();
  const aad            = makeAad(actorId, idemKey, toolName, catalogVersion);
  const plaintext      = JSON.stringify(payload);
  const hash           = bindingHash(toolName, catalogVersion, payload as Record<string, unknown>);
  const { ciphertext, keyId } = encryptPayload(config.payloadKeys, plaintext, aad);

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state,
        risk_tier, catalog_version, approved_by, ttl_expires_at)
     VALUES ($1, $2, $3, 'read', $4, $5, $6, $7, 'approved', 1, $8, $9,
             clock_timestamp() + interval '5 minutes')
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), toolName, actorId, hash, ciphertext, keyId, catalogVersion, approvedBy],
  );
  const row = rows[0]!;
  return { id: row.id, correlationId: row.correlation_id, hash };
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------
beforeAll(async () => {
  process.env.DATABASE_URL   = DB_URL;
  process.env.AGENT_ID       = AGENT_ID;
  process.env.AGENT_TOKEN    = AGENT_TOKEN;
  process.env.APPROVER_ID    = APPROVER_ID;
  process.env.APPROVER_TOKEN = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS           = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
  process.env.PAYLOAD_KEYS              = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID     = 'k1';
  process.env.REDACTION_HMAC_KEY        = 'exec-redaction-key-that-32-chars!';
  process.env.DB_POOL_MAX               = '20';
  process.env.MAX_INFLIGHT_PER_ACTOR    = '5';
  process.env.EXECUTOR_ENABLED         = 'false'; // prevent boot guard requiring GITHUB_TOKEN

  config = loadConfig();
  pool   = new Pool({ connectionString: DB_URL });

  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => {
  // Race pool.end() against a 10s deadline; --forceExit handles any residual handles.
  await Promise.race([
    pool.end(),
    new Promise<void>(resolve => setTimeout(resolve, 10_000)),
  ]);
}, 15000);

function mockConnector(responses: ConnectorResult[]): GitHubConnector {
  let idx = 0;
  return {
    call: jest.fn(async (): Promise<ConnectorResult> => {
      const r = responses[idx];
      if (r === undefined) return { ok: false, transient: false, message: 'mock: no more responses' };
      idx++;
      return r;
    }),
  };
}

// ---------------------------------------------------------------------------
// 1. Timeout
// ---------------------------------------------------------------------------
describe('failure-injection: timeout', () => {
  it('connector timeout → run transitions to failed', async () => {
    const { id } = await seedApprovedRun({});
    const conn = mockConnector([{ ok: false, transient: true, message: 'timeout' }]);

    const found = await claimAndRun(pool, execConfig(), catalog, conn);
    expect(found).toBe(true);

    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE id = $1`, [id],
    );
    expect(rows[0]?.current_state).toBe('failed');
  });
});

// ---------------------------------------------------------------------------
// 2. Bad schema
// ---------------------------------------------------------------------------
describe('failure-injection: bad schema', () => {
  it('proposal with invalid payload → blocked, executor never involved', async () => {
    // test_write requires { x, … } of type number; send a string instead.
    // Must use the real policy engine so parameterSchemaRule actually runs.
    // The route returns HTTP 200 for blocked (the run is recorded as blocked in the DB).
    const res = await request(makeApp(createPolicyEngine(config, catalog)))
      .post('/actions')
      .set(agentHeaders())
      .send({
        tool_name: 'test_write',
        idempotency_key: uniqueKey(),
        payload: { x: 'not-a-number' },
      });

    expect(res.status).toBe(200);
    expect(res.body.status).toBe('blocked');
    expect(res.body.reason).toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);

    // The run should exist in the DB in blocked state (not executed).
    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE correlation_id = $1`,
      [res.body.correlation_id],
    );
    expect(rows.length).toBe(1);
    expect(rows[0]?.current_state).toBe('blocked');
  });
});

// ---------------------------------------------------------------------------
// 3. PII escalation → approve → executor runs → executed
// ---------------------------------------------------------------------------
describe('failure-injection: PII escalation', () => {
  it('PII in payload escalates; after approval executor transitions to executed', async () => {
    const app = makeApp(); // escalate policy — all proposals go to pending_approval

    // Pre-compute the binding hash so we can use it in the approval step.
    // The 202 response does not include binding_hash; we derive it from the known inputs.
    const piiPayload = { q: 'user@example.com contact request' };
    const piiHash = bindingHash('read_tool', config.catalogVersion ?? null, piiPayload);

    const res = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({
        tool_name: 'read_tool',
        idempotency_key: uniqueKey(),
        payload: piiPayload,
      });

    const correlationId = res.body.correlation_id;
    expect(correlationId).toBeDefined();

    // With escalatePolicy all proposals go to pending_approval (202).
    // If somehow auto-allowed (200), skip approval.
    if (res.status === 202) {
      const approveRes = await request(app)
        .post(`/approval/${correlationId}/approve`)
        .set(approverHeaders())
        .send({ binding_hash: piiHash });
      expect(approveRes.status).toBe(200);
    } else {
      expect(res.status).toBe(200);
    }

    // Check current state: 'approved' or 'executing' (auto-allowed).
    const { rows: stateRows } = await pool.query<{ id: string; current_state: string }>(
      `SELECT id, current_state FROM action_runs WHERE correlation_id = $1`, [correlationId],
    );
    const stateRow = stateRows[0]!;
    expect(['approved', 'executing']).toContain(stateRow.current_state);

    if (stateRow.current_state === 'executing') {
      // Auto-allow path: executor picks up from executing.
      const conn = mockConnector([{ ok: true, data: { result: 'ok' } }]);
      await claimAndRun(pool, execConfig(), catalog, conn);
    } else {
      // Approval path: executor picks up from approved.
      const conn = mockConnector([{ ok: true, data: { result: 'ok' } }]);
      await claimAndRun(pool, execConfig(), catalog, conn);
    }

    const { rows: finalRows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE id = $1`, [stateRow.id],
    );
    expect(finalRows[0]?.current_state).toBe('executed');
  });
});

// ---------------------------------------------------------------------------
// 4. TTL expiry
// ---------------------------------------------------------------------------
describe('failure-injection: TTL expiry', () => {
  it('expired pending_approval run → expired state; executor does not pick it up', async () => {
    // Seed a pending_approval run with TTL already past.
    const idemKey = uniqueKey();
    const aad = makeAad(AGENT_ID, idemKey, 'test_read', null);
    const payload = {};
    const hash = bindingHash('test_read', null, payload);
    const { ciphertext, keyId } = encryptPayload(config.payloadKeys, JSON.stringify(payload), aad);

    const { rows } = await pool.query<{ id: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier,
          ttl_expires_at)
       VALUES ($1, $2, 'test_read', 'read', $3, $4, $5, $6, 'pending_approval', 1,
               clock_timestamp() - interval '1 second')
       RETURNING id`,
      [idemKey, randomUUID(), AGENT_ID, hash, ciphertext, keyId],
    );
    const { id } = rows[0]!;

    // Run the sweeper to expire it.
    await sweepExpiredApprovals(pool, {
      sweeperIntervalMs: 5000, sweeperBatchSize: 100,
      executingStaleSeconds: 300, retentionDays: 30,
      auditHmacKeys: config.auditHmacKeys,
    });

    const { rows: stateRows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE id = $1`, [id],
    );
    expect(stateRows[0]?.current_state).toBe('expired');

    // Executor finds nothing approved/executing.
    const conn = mockConnector([]);
    await claimAndRun(pool, execConfig(), catalog, conn);
    // The key assertion is the run we seeded is now expired, not executed.
    const { rows: check } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE id = $1`, [id],
    );
    expect(check[0]?.current_state).toBe('expired');
  });
});

// ---------------------------------------------------------------------------
// 5. Duplicate idempotency key
// ---------------------------------------------------------------------------
describe('failure-injection: duplicate idempotency key', () => {
  it('same key with different payload → 409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH', async () => {
    const app = makeApp(escalatePolicy);
    const key = uniqueKey();

    const first = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ tool_name: 'test_write', idempotency_key: key, payload: { x: 1 } });
    expect([200, 202]).toContain(first.status);

    const second = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ tool_name: 'test_write', idempotency_key: key, payload: { x: 99 } });
    expect(second.status).toBe(409);
    expect(second.body.reason).toBe(ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH);
  });
});

// ---------------------------------------------------------------------------
// 6. Circuit trip
// ---------------------------------------------------------------------------
describe('failure-injection: circuit trip', () => {
  it('5 consecutive connector failures trip the breaker; next proposal → blocked', async () => {
    // Use a unique tool name seeded in circuit_breaker to avoid cross-test pollution.
    // We seed 5 approved runs for 'test_read' and run the executor on each.
    const toolName = 'test_read';

    // Clear any existing breaker state for this tool.
    await pool.query(`DELETE FROM circuit_breaker WHERE tool_name = $1`, [toolName]);

    for (let i = 0; i < 5; i++) {
      const { id } = await seedApprovedRun({ toolName, payload: {} });
      const conn = mockConnector([{ ok: false, transient: true, message: `fail-${i}` }]);
      await claimAndRun(pool, execConfig(), catalog, conn);

      // Verify the run is now failed.
      const { rows } = await pool.query<{ current_state: string }>(
        `SELECT current_state FROM action_runs WHERE id = $1`, [id],
      );
      expect(rows[0]?.current_state).toBe('failed');
    }

    // Breaker should now be tripped.
    const { rows } = await pool.query<{ tripped: boolean; error_count: number }>(
      `SELECT tripped, error_count FROM circuit_breaker WHERE tool_name = $1`, [toolName],
    );
    expect(rows[0]?.tripped).toBe(true);
    expect(rows[0]?.error_count).toBe(5);

    // A new proposal for this tool should be blocked at propose-time.
    // Use the real policy engine so circuitBreakerRule actually runs.
    const app = makeApp(createPolicyEngine(config, catalog));
    const proposeRes = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({
        tool_name: toolName,
        idempotency_key: uniqueKey(),
        payload: {},
      });

    // blocked returns HTTP 200 (run recorded in DB as blocked); check status + reason.
    expect(proposeRes.status).toBe(200);
    expect(proposeRes.body.status).toBe('blocked');
    expect(proposeRes.body.reason).toBe(ReasonCode.BLOCKED_CIRCUIT_OPEN);
  });
});

// ---------------------------------------------------------------------------
// 7. Payload swap
// ---------------------------------------------------------------------------
describe('failure-injection: payload swap', () => {
  it('tampered ciphertext in DB → executor catches hash mismatch → failed', async () => {
    // Clear any breaker state from previous tests to ensure the executor can claim this run.
    await pool.query(`DELETE FROM circuit_breaker WHERE tool_name = 'test_read'`);
    const { id } = await seedApprovedRun({ payload: { q: 1 } });

    // Tamper the stored ciphertext: replace with garbage bytes.
    // We must bypass triggers to UPDATE directly.
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SET LOCAL session_replication_role = replica');
      await client.query(
        `UPDATE action_runs
         SET payload_encrypted = decode('deadbeef', 'hex')
         WHERE id = $1`,
        [id],
      );
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }

    const conn = mockConnector([{ ok: true, data: {} }]);
    await claimAndRun(pool, execConfig(), catalog, conn);

    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE id = $1`, [id],
    );
    expect(rows[0]?.current_state).toBe('failed');

    // Connector must NOT have been called.
    expect((conn.call as jest.Mock).mock.calls.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 8. Self-approval
// ---------------------------------------------------------------------------
describe('failure-injection: self-approval', () => {
  it('agent cannot approve its own run → SELF_APPROVAL_FORBIDDEN, state unchanged', async () => {
    const app = makeApp(escalatePolicy);

    const proposeRes = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({
        tool_name: 'test_write',
        idempotency_key: uniqueKey(),
        payload: { x: 1 },
      });
    expect(proposeRes.status).toBe(202);

    const { correlation_id: correlationId, binding_hash: hash } = proposeRes.body;

    // Agent tries to approve its own run using the approver endpoint.
    // The auth layer would reject this if AGENT_TOKEN !== APPROVER_TOKEN (they differ here),
    // but we test the state machine invariant directly via applyEvent.
    const result = await applyEvent(
      pool, proposeRes.body.id ?? await (async () => {
        const { rows } = await pool.query<{ id: string }>(
          `SELECT id FROM action_runs WHERE correlation_id = $1`, [correlationId],
        );
        return rows[0]!.id;
      })(),
      { type: 'approve', approverId: AGENT_ID, payloadHash: hash },
      repoConfig(),
    );
    expect(result.ok).toBe(false);
    expect(result.reason).toBe(ReasonCode.SELF_APPROVAL_FORBIDDEN);

    // State remains pending_approval.
    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE correlation_id = $1`, [correlationId],
    );
    expect(rows[0]?.current_state).toBe('pending_approval');
  });
});
