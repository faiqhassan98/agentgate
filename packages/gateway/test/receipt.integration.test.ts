/**
 * Integration tests for the verifiable approval receipt flow.
 * Requires a live Postgres instance with all migrations applied.
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import { generateKeyPairSync, createPublicKey } from 'node:crypto';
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
import { verifyReceiptSig } from '../src/receipt/signer';
import type { StoredReceipt } from '../src/receipt/types';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const DB_URL         = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-receipt-001';
const APPROVER_ID    = 'approver-receipt-001';
const ENC_KEY_HEX    = 'b'.repeat(64);
const AUDIT_KEY      = 'receipt-audit-key-that-is-32ch!!';

const SEED_TOOL        = 'test_write';
const SEED_PAYLOAD_OBJ = { receipt: true } as const;
const SEED_PAYLOAD_STR = JSON.stringify(SEED_PAYLOAD_OBJ);

// ---------------------------------------------------------------------------
// Generate an Ed25519 keypair for receipt signing
// ---------------------------------------------------------------------------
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

const { envValue: RECEIPT_KEY_ENV, publicKeyDer: RECEIPT_PUBLIC_KEY_DER } = generateReceiptKeyEnv();

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
let pool: Pool;
let config: GatewayConfig;
let configNoReceipt: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }
function uniqueKey()       { return `rkey-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function makeApp(cfg: GatewayConfig = config) {
  return createApp(cfg, pool, catalog, escalatePolicy);
}

// ---------------------------------------------------------------------------
// Helper: seed a pending_approval run directly in DB
// ---------------------------------------------------------------------------
async function seedPendingRun(opts: { actorId?: string } = {}): Promise<{
  id: string; correlationId: string; hash: string;
}> {
  const actorId        = opts.actorId ?? AGENT_ID;
  const catalogVersion = null;
  const idemKey        = uniqueKey();
  const ttlAt          = new Date(Date.now() + 5 * 60 * 1000);
  const aad            = makeAad(actorId, idemKey, SEED_TOOL, catalogVersion);
  const hash           = bindingHash(SEED_TOOL, catalogVersion, SEED_PAYLOAD_OBJ);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, SEED_PAYLOAD_STR, aad);

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'pending_approval', 2, $8, $9)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), SEED_TOOL, actorId, hash, encrypted, payloadKeyId, ttlAt, catalogVersion],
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
  process.env.REDACTION_HMAC_KEY        = 'receipt-redaction-key-32-chars!!';

  // Config with receipt signing enabled
  process.env.RECEIPT_SIGNING_KEYS           = RECEIPT_KEY_ENV;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID  = 'rk1';
  config = loadConfig();

  // Config WITHOUT receipt signing (omit the keys)
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  configNoReceipt = loadConfig();

  // Restore for subsequent loadConfig calls
  process.env.RECEIPT_SIGNING_KEYS          = RECEIPT_KEY_ENV;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';

  pool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// GET /approval/:id/receipt — 404 before decision
// ---------------------------------------------------------------------------
describe('GET /approval/:id/receipt — before decision', () => {
  it('returns 404 when run exists but no receipt yet', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(res.status).toBe(404);
  });

  it('returns 401 without authentication', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`);
    expect(res.status).toBe(401);
  });

  it('returns 401 for a non-existent correlationId without auth', async () => {
    const res = await request(makeApp())
      .get(`/approval/${randomUUID()}/receipt`);
    expect(res.status).toBe(401);
  });
});

// ---------------------------------------------------------------------------
// Full approve flow → receipt
// ---------------------------------------------------------------------------
describe('approve → receipt', () => {
  let correlationId: string;
  let hash: string;

  beforeEach(async () => {
    ({ correlationId, hash } = await seedPendingRun({}));
    const approveRes = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(approveRes.status).toBe(200);
    // writeReceipt is non-blocking; give it a tick to complete
    await new Promise(resolve => setTimeout(resolve, 50));
  });

  it('agent can fetch receipt after approval', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(res.status).toBe(200);
    const body = res.body as StoredReceipt;
    expect(body.receipt.decision).toBe('approved');
    expect(body.receipt.correlation_id).toBe(correlationId);
    expect(body.receipt.approver_id).toBe(APPROVER_ID);
    expect(body.receipt.tool_name).toBe(SEED_TOOL);
    expect(typeof body.signature).toBe('string');
    expect(body.signature.length).toBeGreaterThan(0);
  });

  it('approver can also fetch receipt', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect((res.body as StoredReceipt).receipt.decision).toBe('approved');
  });

  it('signature is valid Ed25519 over the receipt', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(res.status).toBe(200);
    const { receipt, signature } = res.body as StoredReceipt;
    const valid = verifyReceiptSig(receipt, signature, RECEIPT_PUBLIC_KEY_DER);
    expect(valid).toBe(true);
  });

  it('tampered receipt fails signature verification', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(res.status).toBe(200);
    const { receipt, signature } = res.body as StoredReceipt;
    const tampered = { ...receipt, approver_id: 'evil-actor' };
    const valid = verifyReceiptSig(tampered, signature, RECEIPT_PUBLIC_KEY_DER);
    expect(valid).toBe(false);
  });

  it('receipt fields match the run data', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    const { receipt } = res.body as StoredReceipt;
    expect(receipt.v).toBe(1);
    expect(receipt.correlation_id).toBe(correlationId);
    expect(receipt.tool_name).toBe(SEED_TOOL);
    expect(receipt.catalog_version).toBeNull();
    expect(receipt.binding_hash).toBe(hash);
    expect(receipt.decision).toBe('approved');
    expect(receipt.approver_id).toBe(APPROVER_ID);
    expect(typeof receipt.audit_seq_no).toBe('number');
    expect(typeof receipt.audit_event_hash).toBe('string');
    expect(receipt.key_id).toBe('rk1');
  });
});

// ---------------------------------------------------------------------------
// Full reject flow → receipt
// ---------------------------------------------------------------------------
describe('reject → receipt', () => {
  let correlationId: string;

  beforeEach(async () => {
    ({ correlationId } = await seedPendingRun({}));
    const rejectRes = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders());
    expect(rejectRes.status).toBe(200);
    await new Promise(resolve => setTimeout(resolve, 50));
  });

  it('agent can fetch reject receipt', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(res.status).toBe(200);
    const body = res.body as StoredReceipt;
    expect(body.receipt.decision).toBe('rejected');
    expect(body.receipt.approver_id).toBe(APPROVER_ID);
  });

  it('reject receipt signature is valid', async () => {
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    const { receipt, signature } = res.body as StoredReceipt;
    const valid = verifyReceiptSig(receipt, signature, RECEIPT_PUBLIC_KEY_DER);
    expect(valid).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// No receipt signing keys configured
// ---------------------------------------------------------------------------
describe('no receipt signing keys', () => {
  it('GET /receipt-keys returns empty array when no keys configured', async () => {
    const res = await request(makeApp(configNoReceipt)).get('/receipt-keys');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ keys: [] });
  });

  it('no receipt is written when signing keys are absent', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    await request(makeApp(configNoReceipt))
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    await new Promise(resolve => setTimeout(resolve, 50));
    const res = await request(makeApp(configNoReceipt))
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(res.status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// GET /receipt-keys — public endpoint
// ---------------------------------------------------------------------------
describe('GET /receipt-keys', () => {
  it('returns active public key without authentication', async () => {
    const res = await request(makeApp()).get('/receipt-keys');
    expect(res.status).toBe(200);
    const { keys } = res.body as { keys: Array<{ id: string; public_key_pem: string; active: boolean }> };
    expect(keys).toHaveLength(1);
    expect(keys[0]!.id).toBe('rk1');
    expect(keys[0]!.active).toBe(true);
    expect(keys[0]!.public_key_pem).toContain('BEGIN PUBLIC KEY');
  });

  it('public key from /receipt-keys verifies receipt signatures', async () => {
    // Seed a run, approve it, fetch the receipt
    const { correlationId, hash } = await seedPendingRun({});
    await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    await new Promise(resolve => setTimeout(resolve, 50));

    // Fetch receipt
    const receiptRes = await request(makeApp())
      .get(`/approval/${correlationId}/receipt`)
      .set(agentHeaders());
    expect(receiptRes.status).toBe(200);
    const { receipt, signature } = receiptRes.body as StoredReceipt;

    // Fetch public key from /receipt-keys and derive DER
    const keysRes = await request(makeApp()).get('/receipt-keys');
    const pubPem: string = (keysRes.body as { keys: Array<{ public_key_pem: string }> }).keys[0]!.public_key_pem;
    const pubDer = createPublicKey(pubPem).export({ type: 'spki', format: 'der' }) as Buffer;

    expect(verifyReceiptSig(receipt, signature, pubDer)).toBe(true);
  });
});
