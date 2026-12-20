/**
 * Integration tests for the Evidence Pack endpoints:
 *   GET /actions/:correlation_id/evidence
 *   GET /agents/:agent_id/evidence
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { randomUUID } from 'node:crypto';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const DB_URL         = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const AGENT_TOKEN    = 'agent-token-evidence-32-chars-min';
const APPROVER_TOKEN = 'approver-token-evidence-32chars!';
const AGENT_ID       = 'agent-evidence-001';
const APPROVER_ID    = 'approver-evidence-001';
const ENC_KEY_HEX    = 'c'.repeat(64);
const AUDIT_KEY      = 'evidence-audit-key-that-is-32ch!';
const SEED_TOOL      = 'test_write';
const SEED_PAYLOAD   = { seeded: true } as const;

function generateReceiptKeyEnv(): { envValue: string; publicKeyDer: Buffer } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
  });
  const privBuf = Buffer.from(privateKey as unknown as ArrayBuffer);
  const privB64 = privBuf.toString('base64url');
  const publicKeyDer = Buffer.from(publicKey as unknown as ArrayBuffer);
  return { envValue: `rk1:${privB64}`, publicKeyDer };
}

const { envValue: RECEIPT_KEY_ENV } = generateReceiptKeyEnv();

let pool: Pool;
let config: GatewayConfig;
let configNoReceipt: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }
function uniqueKey()       { return `evkey-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function makeApp(cfg: GatewayConfig = config) {
  return createApp(cfg, pool, catalog, escalatePolicy);
}

// ---------------------------------------------------------------------------
// Helper: seed a pending_approval run
// ---------------------------------------------------------------------------
async function seedPendingRun(opts: { actorId?: string; toolName?: string } = {}): Promise<{
  id: string; correlationId: string; hash: string;
}> {
  const actorId        = opts.actorId  ?? AGENT_ID;
  const toolName       = opts.toolName ?? SEED_TOOL;
  const catalogVersion = null;
  const idemKey        = uniqueKey();
  const ttlAt          = new Date(Date.now() + 5 * 60 * 1000);
  const aad            = makeAad(actorId, idemKey, toolName, catalogVersion);
  const hash           = bindingHash(toolName, catalogVersion, SEED_PAYLOAD);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, JSON.stringify(SEED_PAYLOAD), aad);

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'pending_approval', 2, $8, $9)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), toolName, actorId, hash, encrypted, payloadKeyId, ttlAt, catalogVersion],
  );
  const { id, correlation_id: correlationId } = rows[0]!;
  return { id, correlationId, hash };
}

// ---------------------------------------------------------------------------
// Helper: seed a run directly in a terminal state (bypassing state machine)
// ---------------------------------------------------------------------------
async function seedTerminalRun(opts: {
  state: 'blocked' | 'rejected' | 'executed' | 'failed' | 'expired';
  actorId?: string;
}): Promise<{ id: string; correlationId: string; hash: string }> {
  const actorId        = opts.actorId ?? AGENT_ID;
  const catalogVersion = null;
  const idemKey        = uniqueKey();
  const ttlAt          = new Date(Date.now() + 5 * 60 * 1000);
  const hash           = bindingHash(SEED_TOOL, catalogVersion, SEED_PAYLOAD);
  const aad            = makeAad(actorId, idemKey, SEED_TOOL, catalogVersion);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, JSON.stringify(SEED_PAYLOAD), aad);

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, $8, 2, $9, $10)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), SEED_TOOL, actorId, hash, encrypted, payloadKeyId, opts.state, ttlAt, catalogVersion],
  );
  const { id, correlation_id: correlationId } = rows[0]!;
  return { id, correlationId, hash };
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
  process.env.REDACTION_HMAC_KEY        = 'evidence-redaction-key-32chars!!';

  process.env.RECEIPT_SIGNING_KEYS          = RECEIPT_KEY_ENV;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';
  config = loadConfig();

  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  configNoReceipt = loadConfig();

  process.env.RECEIPT_SIGNING_KEYS          = RECEIPT_KEY_ENV;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';

  pool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// GET /actions/:id/evidence
// ---------------------------------------------------------------------------
describe('GET /actions/:correlation_id/evidence', () => {
  it('returns 404 for unknown correlation_id', async () => {
    const res = await request(makeApp())
      .get(`/actions/${randomUUID()}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(404);
  });

  it('returns 403 when called with agent token', async () => {
    const { correlationId } = await seedTerminalRun({ state: 'blocked' });
    const res = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(agentHeaders());
    expect(res.status).toBe(403);
  });

  it('returns 409 for a run not in a terminal state', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(409);
    expect(res.body.error).toBe('RUN_NOT_TERMINAL');
  });

  it('returns 200 with receipt null for a blocked run', async () => {
    const { correlationId } = await seedTerminalRun({ state: 'blocked' });
    const res = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.v).toBe(1);
    expect(res.body.bundle_kind).toBe('single_run');
    expect(res.body.runs).toHaveLength(1);
    expect(res.body.runs[0].receipt).toBeNull();
    expect(res.body.runs[0].current_state).toBe('blocked');
  });

  it('returns 200 with receipt for a rejected run after full reject flow', async () => {
    const { correlationId, hash } = await seedPendingRun({});

    const rejectRes = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({});
    expect(rejectRes.status).toBe(200);

    // Wait briefly for async receipt write
    await new Promise(r => setTimeout(r, 100));

    const res = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.runs[0].current_state).toBe('rejected');
    expect(res.body.runs[0].audit_events.length).toBeGreaterThan(0);
    // reject also writes a signed receipt (decision: 'rejected')
    expect(res.body.runs[0].receipt).not.toBeNull();
    expect(res.body.runs[0].receipt.receipt.decision).toBe('rejected');
    void hash;
  });

  it('returns 200 with receipt non-null for an approved run', async () => {
    const { correlationId, hash } = await seedPendingRun({});

    const approveRes = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(approveRes.status).toBe(200);

    // Wait briefly for async receipt write before advancing state
    await new Promise(r => setTimeout(r, 100));

    // approved is not terminal; walk through legal transitions: approved -> executing -> executed
    await pool.query(
      `UPDATE action_runs SET current_state = 'executing', execution_claimed_at = now() WHERE correlation_id = $1`,
      [correlationId],
    );
    await pool.query(
      `UPDATE action_runs SET current_state = 'executed', execution_result = '{}' WHERE correlation_id = $1`,
      [correlationId],
    );

    const res = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.v).toBe(1);
    expect(res.body.bundle_kind).toBe('single_run');
    const run = res.body.runs[0];
    expect(run.receipt).not.toBeNull();
    expect(run.receipt.receipt.correlation_id).toBe(correlationId);
    expect(run.audit_events.length).toBeGreaterThan(0);
    expect(res.body.embedded_keys.length).toBeGreaterThan(0);
    expect(res.body.embedded_keys[0].key_id).toBe('rk1');
  });

  it('returns 200 with embedded_keys empty when signing not configured', async () => {
    const { correlationId } = await seedTerminalRun({ state: 'blocked' });
    const res = await request(makeApp(configNoReceipt))
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.embedded_keys).toEqual([]);
  });

  it('returns 200 with correct schema fields', async () => {
    const { correlationId } = await seedTerminalRun({ state: 'failed' });
    const res = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    const body = res.body;
    expect(body.v).toBe(1);
    expect(typeof body.exported_at).toBe('string');
    expect(Array.isArray(body.runs)).toBe(true);
    expect(Array.isArray(body.embedded_keys)).toBe(true);
    const run = body.runs[0];
    expect(typeof run.correlation_id).toBe('string');
    expect(typeof run.tool_name).toBe('string');
    expect(typeof run.actor_id).toBe('string');
    expect(typeof run.payload_hash).toBe('string');
    expect(typeof run.current_state).toBe('string');
    expect(Array.isArray(run.audit_events)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// GET /agents/:agent_id/evidence
// ---------------------------------------------------------------------------
describe('GET /agents/:agent_id/evidence', () => {
  const RANGE_AGENT = 'range-agent-001';

  it('returns 403 when called with agent token', async () => {
    const from = new Date(Date.now() - 60000).toISOString();
    const to   = new Date().toISOString();
    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=${from}&to=${to}`)
      .set(agentHeaders());
    expect(res.status).toBe(403);
  });

  it('returns 400 when from param is missing', async () => {
    const to = new Date().toISOString();
    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?to=${to}`)
      .set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('MISSING_PARAM');
    expect(res.body.fields).toContain('from');
  });

  it('returns 400 when to param is missing', async () => {
    const from = new Date(Date.now() - 60000).toISOString();
    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=${from}`)
      .set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('MISSING_PARAM');
    expect(res.body.fields).toContain('to');
  });

  it('returns 400 when range exceeds 30 days', async () => {
    const from = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString();
    const to   = new Date().toISOString();
    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
      .set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('RANGE_TOO_LARGE');
  });

  it('returns 400 when timestamps are invalid', async () => {
    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=not-a-date&to=also-not-a-date`)
      .set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('INVALID_TIMESTAMP');
  });

  it('returns 404 when no runs found in range', async () => {
    const from = new Date(1970, 0, 1).toISOString();
    const to   = new Date(1970, 0, 2).toISOString();
    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
      .set(approverHeaders());
    expect(res.status).toBe(404);
  });

  it('returns 200 with agent_range bundle for runs in range', async () => {
    // Seed two terminal runs for the range agent
    await seedTerminalRun({ state: 'blocked', actorId: RANGE_AGENT });
    await seedTerminalRun({ state: 'failed',  actorId: RANGE_AGENT });

    const from = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const to   = new Date(Date.now() + 60 * 60 * 1000).toISOString();

    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.v).toBe(1);
    expect(res.body.bundle_kind).toBe('agent_range');
    expect(res.body.runs.length).toBeGreaterThanOrEqual(2);
    for (const run of res.body.runs) {
      expect(run.actor_id).toBe(RANGE_AGENT);
    }
  });

  it('embedded_keys in range bundle matches signing config', async () => {
    await seedTerminalRun({ state: 'expired', actorId: RANGE_AGENT });
    const from = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const to   = new Date(Date.now() + 60 * 60 * 1000).toISOString();

    const res = await request(makeApp())
      .get(`/agents/${RANGE_AGENT}/evidence?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    // With receipt signing configured, embedded_keys should be present
    expect(res.body.embedded_keys.length).toBeGreaterThan(0);

    const resNoSign = await request(makeApp(configNoReceipt))
      .get(`/agents/${RANGE_AGENT}/evidence?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
      .set(approverHeaders());
    expect(resNoSign.status).toBe(200);
    expect(resNoSign.body.embedded_keys).toEqual([]);
  });
});
