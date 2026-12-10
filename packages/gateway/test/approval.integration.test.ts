import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { hashCanonical } from '../src/audit/canonical';
import { randomUUID } from 'node:crypto';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

// ---------------------------------------------------------------------------
// Config + pool
// ---------------------------------------------------------------------------
const DB_URL = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-001';
const APPROVER_ID    = 'approver-001';
const ENC_KEY_HEX    = 'a'.repeat(64);
const AUDIT_KEY      = 'test-audit-key-that-is-32-chars!!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }
function uniqueKey()       { return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

// Shared app: escalate policy
const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function makeApp(policy: PolicyFn = escalatePolicy) {
  return createApp(config, pool, catalog, policy);
}

// ---------------------------------------------------------------------------
// Helper: seed a pending_approval run directly in DB (bypassing the route)
// ---------------------------------------------------------------------------
async function seedPendingRun(opts: {
  actorId?: string;
  hash?: string;
  ttlOffsetMs?: number;
}): Promise<{ id: string; correlationId: string; hash: string }> {
  const actorId   = opts.actorId   ?? AGENT_ID;
  const idemKey   = uniqueKey();
  const ttlMs     = opts.ttlOffsetMs ?? 5 * 60 * 1000;
  const ttlAt     = new Date(Date.now() + ttlMs);

  // Build a valid encrypted payload (matches AAD for the actor + idemKey)
  const aad       = makeAad(actorId, idemKey);
  const payload   = JSON.stringify({ seeded: true });
  // Use the real hash of the canonical payload so the detail route's re-hash check passes
  const hash      = opts.hash ?? hashCanonical(payload);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, payload, aad);

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at)
     VALUES ($1, $2, 'test_write', 'write', $3, $4, $5, $6, 'pending_approval', 2, $7)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), actorId, hash, encrypted, payloadKeyId, ttlAt],
  );
  const { id, correlation_id: correlationId } = rows[0];
  await pool.query(
    `INSERT INTO pending_approval (correlation_id, action_run_id, payload_hash, ttl_expires_at)
     VALUES ($1, $2, $3, $4)`,
    [correlationId, id, hash, ttlAt],
  );
  return { id, correlationId, hash };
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

  config = loadConfig();
  pool   = new Pool({ connectionString: DB_URL });

  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// GET /approval/:id — poll
// ---------------------------------------------------------------------------
describe('GET /approval/:id', () => {
  it('returns 200 with current status for the agent', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp()).get(`/approval/${correlationId}`).set(agentHeaders());
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('pending_approval');
    expect(res.body.correlation_id).toBe(correlationId);
  });

  it('returns 404 for an unknown correlation_id', async () => {
    const res = await request(makeApp()).get(`/approval/${randomUUID()}`).set(agentHeaders());
    expect(res.status).toBe(404);
  });

  it("returns 404 for another actor's run (actor_id scope)", async () => {
    // Seed a run with a different actorId
    const { correlationId } = await seedPendingRun({ actorId: 'other-agent' });
    // Our agent (AGENT_ID) should not see it
    const res = await request(makeApp()).get(`/approval/${correlationId}`).set(agentHeaders());
    expect(res.status).toBe(404);
  });

  it('returns 403 when called with approver token', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp()).get(`/approval/${correlationId}`).set(approverHeaders());
    expect(res.status).toBe(403);
  });

  it('returns approved: false for a pending run', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp()).get(`/approval/${correlationId}`).set(agentHeaders());
    expect(res.status).toBe(200);
    expect(res.body.approved).toBe(false);
  });

  it('returns approved: true after the run is approved', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: hash });
    const res = await request(makeApp()).get(`/approval/${correlationId}`).set(agentHeaders());
    expect(res.status).toBe(200);
    expect(res.body.approved).toBe(true);
    expect(res.body.status).toBe('approved');
  });
});

// ---------------------------------------------------------------------------
// GET /approval/:id/detail
// ---------------------------------------------------------------------------
describe('GET /approval/:id/detail', () => {
  it('returns decrypted payload + metadata for approver', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.payload).toEqual({ seeded: true });
    expect(res.body.payload_hash).toBe(hash);
    expect(res.body.tool_name).toBe('test_write');
    expect(res.body.action_class).toBe('write');
  });

  it('sets Cache-Control: no-store on detail response', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('returns 403 when called with agent token', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(agentHeaders());
    expect(res.status).toBe(403);
  });

  it('returns 404 for an unknown correlation_id', async () => {
    const res = await request(makeApp()).get(`/approval/${randomUUID()}/detail`).set(approverHeaders());
    expect(res.status).toBe(404);
  });

  it('returns 404 when run is not pending_approval (e.g. already approved)', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    // Approve it first so the state becomes 'approved'
    await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: hash });
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    expect(res.status).toBe(404);
  });

  it('returns 404 when run is not pending_approval (e.g. rejected)', async () => {
    const { correlationId } = await seedPendingRun({});
    await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({});
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    expect(res.status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// POST /approval/:id/approve
// ---------------------------------------------------------------------------
describe('POST /approval/:id/approve', () => {
  it('approves with correct hash → 200 approved', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: hash });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
  });

  it('wrong hash → 409 PAYLOAD_HASH_MISMATCH (run rejected)', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: 'b'.repeat(64) });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_HASH_MISMATCH);
  });

  it('self-approval (approver is also actor) → 403 SELF_APPROVAL_FORBIDDEN', async () => {
    // Seed a run where actor_id === APPROVER_ID (the approver)
    const { correlationId, hash } = await seedPendingRun({ actorId: APPROVER_ID });
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: hash });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe(ReasonCode.SELF_APPROVAL_FORBIDDEN);
  });

  it('expired run → 409 APPROVAL_EXPIRED', async () => {
    // Seed a run with a TTL that expired 1 ms ago
    const { correlationId, hash } = await seedPendingRun({ ttlOffsetMs: -1 });
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.APPROVAL_EXPIRED);
  });

  it('unknown correlation_id → 404', async () => {
    const res = await request(makeApp())
      .post(`/approval/${randomUUID()}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: 'a'.repeat(64) });
    expect(res.status).toBe(404);
  });

  it('missing payload_hash → 400', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({});
    expect(res.status).toBe(400);
  });

  it('agent token on approve route → 403', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(agentHeaders())
      .send({ payload_hash: hash });
    expect(res.status).toBe(403);
  });

  it('concurrent approve + approve: one succeeds, the other gets 409 STATE_CONFLICT', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const app = makeApp();
    const [r1, r2] = await Promise.all([
      request(app).post(`/approval/${correlationId}/approve`).set(approverHeaders()).send({ payload_hash: hash }),
      request(app).post(`/approval/${correlationId}/approve`).set(approverHeaders()).send({ payload_hash: hash }),
    ]);
    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toContain(200);
    expect(statuses).toContain(409);
    const loser = r1.status === 409 ? r1 : r2;
    expect(loser.body.error).toMatch(/STATE_CONFLICT|INVALID_TRANSITION/);
  });
});

// ---------------------------------------------------------------------------
// POST /approval/:id/reject
// ---------------------------------------------------------------------------
describe('POST /approval/:id/reject', () => {
  it('rejects a pending run → 200 rejected', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({});
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('rejected');
  });

  it('reject already-rejected run → 409 INVALID_TRANSITION', async () => {
    const { correlationId } = await seedPendingRun({});
    await pool.query(`UPDATE action_runs SET current_state = 'rejected' WHERE correlation_id = $1`, [correlationId]);

    const res = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({});
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.INVALID_TRANSITION);
  });

  it('unknown correlation_id → 404', async () => {
    const res = await request(makeApp())
      .post(`/approval/${randomUUID()}/reject`)
      .set(approverHeaders())
      .send({});
    expect(res.status).toBe(404);
  });

  it('agent token on reject route → 403', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(agentHeaders())
      .send({});
    expect(res.status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// :id UUID validation (router.param guard)
// ---------------------------------------------------------------------------
describe('approval router — :id UUID validation', () => {
  it(':id containing \\n → 404 on poll (agent)', async () => {
    const res = await request(makeApp())
      .get('/approval/bad%0Aid')
      .set(agentHeaders());
    expect(res.status).toBe(404);
  });

  it(':id containing \\n → 404 on detail (approver)', async () => {
    const res = await request(makeApp())
      .get('/approval/bad%0Aid/detail')
      .set(approverHeaders());
    expect(res.status).toBe(404);
  });

  it(':id with arbitrary non-UUID string → 404', async () => {
    const res = await request(makeApp())
      .get('/approval/not-a-uuid')
      .set(agentHeaders());
    expect(res.status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// 409 for STATE_CONFLICT and INVALID_TRANSITION (acceptance criterion)
// ---------------------------------------------------------------------------
describe('409 for STATE_CONFLICT and INVALID_TRANSITION', () => {
  it('approve on a blocked run → 409 INVALID_TRANSITION', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    await pool.query(`UPDATE action_runs SET current_state = 'blocked' WHERE correlation_id = $1`, [correlationId]);
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.INVALID_TRANSITION);
  });
});

// ---------------------------------------------------------------------------
// payload_hash normalisation (uppercase → lowercase)
// ---------------------------------------------------------------------------
describe('POST /approval/:id/approve — payload_hash normalisation', () => {
  it('uppercase correct hash is accepted and results in 200 approved', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const upperHash = hash.toUpperCase();
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ payload_hash: upperHash });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
  });
});
