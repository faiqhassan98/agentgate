/**
 * Integration tests: repairMissingReceipts (src/receipt/repair.ts).
 *
 * A receipt is written after the approve/reject transaction commits. When it
 * never was (database or gateway gone in between), the repair step creates it
 * from the recorded decision. These tests check that a repaired receipt is the
 * receipt the normal path writes, byte for byte; that only approve decisions
 * and approver rejections get one; that nothing happens with signing off; and
 * that two instances repairing at once store each receipt once.
 */
import { Pool } from 'pg';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApprovalService } from '../src/services/ApprovalService';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { repairMissingReceipts } from '../src/receipt/repair';
import { verifyReceiptSig } from '../src/receipt/signer';
import { sweepExpiredApprovals } from '../src/sweeper';
import type { ApprovalReceipt } from '../src/receipt/types';

const DB_URL = testDatabaseUrl();
const AGENT_ID = 'repair-agent';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const PUB = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });

let pool: Pool;
let signing: GatewayConfig;   // receipts on
let unsigned: GatewayConfig;  // receipts off: decisions made here have none

interface StoredRow { correlation_id: string; decision: string; receipt_json: ApprovalReceipt; signature: string; key_id: string }

async function receiptOf(correlationId: string): Promise<StoredRow | undefined> {
  const { rows } = await pool.query<StoredRow>(
    'SELECT correlation_id, decision, receipt_json, signature, key_id FROM approval_receipts WHERE correlation_id = $1',
    [correlationId]);
  return rows[0];
}

async function waitReceipt(correlationId: string): Promise<StoredRow> {
  for (let i = 0; i < 100; i++) {
    const r = await receiptOf(correlationId);
    if (r) return r;
    await new Promise(res => setTimeout(res, 50));
  }
  throw new Error('receipt never written');
}

/** Removes a receipt as a test-only superuser action (rows are immutable to everyone else). */
async function dropReceipt(correlationId: string): Promise<void> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SET LOCAL session_replication_role = replica`);
    await c.query('DELETE FROM approval_receipts WHERE correlation_id = $1', [correlationId]);
    await c.query('COMMIT');
  } finally {
    c.release();
  }
}

async function seedPending(opts: { quorumThreshold?: number; ttlSeconds?: number } = {}): Promise<{ id: string; correlationId: string; hash: string }> {
  const tool = 'test_destructive';
  const payload = { x: randomUUID() };
  const idem = `repair-${randomUUID()}`;
  const aad = makeAad(AGENT_ID, idem, tool, null);
  const hash = bindingHash(tool, null, payload);
  const { ciphertext, keyId } = encryptPayload(signing.payloadKeys, JSON.stringify(payload), aad);
  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, payload_encrypted,
        payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, quorum_threshold)
     VALUES ($1, $2, $3, 'destructive', $4, $5, $6, $7, 'pending_approval', 3,
             clock_timestamp() + make_interval(secs => $8), NULL, $9)
     RETURNING id, correlation_id`,
    [idem, randomUUID(), tool, AGENT_ID, hash, ciphertext, keyId, opts.ttlSeconds ?? 300, opts.quorumThreshold ?? 1],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id, hash };
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = AGENT_ID;
  process.env.AGENT_TOKEN = 'repair-agent-token-that-is-32-chars!';
  process.env.APPROVER_ID = 'repair-approver';
  process.env.APPROVER_TOKEN = 'repair-approver-token-that-is-32ch!';
  process.env.AUDIT_HMAC_KEYS = 'k1:repair-audit-key-that-is-32-chars!!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'e'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'repair-redaction-key-that-32-chars!';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  unsigned = loadConfig();
  process.env.RECEIPT_SIGNING_KEYS = `rk1:${PRIV.toString('base64url')}`;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';
  signing = loadConfig();
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;

  pool = new Pool({ connectionString: DB_URL, max: 10 });
  await resetAndMigrate(pool);
});

afterAll(async () => { await pool.end(); });

describe('repairMissingReceipts', () => {
  it('a repaired receipt is the receipt the normal path writes: same fields, same bytes (single approver and quorum)', async () => {
    const svc = createApprovalService(pool, signing);

    const single = await seedPending();
    expect(await svc.approve({ approverId: 'appr-1', correlationId: single.correlationId, bindingHash: single.hash })).toEqual({ kind: 'approved' });
    const rejected = await seedPending();
    expect(await svc.reject({ approverId: 'appr-1', correlationId: rejected.correlationId, rejectionNote: 'no' })).toEqual({ kind: 'rejected' });
    const quorum = await seedPending({ quorumThreshold: 2 });
    expect((await svc.approve({ approverId: 'appr-1', correlationId: quorum.correlationId, bindingHash: quorum.hash })).kind).toBe('vote_recorded');
    expect(await svc.approve({ approverId: 'appr-2', correlationId: quorum.correlationId, bindingHash: quorum.hash })).toEqual({ kind: 'approved' });

    for (const run of [single, rejected, quorum]) {
      const normal = await waitReceipt(run.correlationId);
      await dropReceipt(run.correlationId);
      expect(await receiptOf(run.correlationId)).toBeUndefined();

      await repairMissingReceipts(pool, signing.receiptSigningKeys, 100);
      const repaired = await receiptOf(run.correlationId);
      expect(repaired).toEqual(normal); // receipt_json, signature (Ed25519 is deterministic), decision, key_id
      expect(verifyReceiptSig(repaired!.receipt_json, repaired!.signature, PUB)).toBe(true);
    }
    const q = (await receiptOf(quorum.correlationId))!.receipt_json;
    expect(q).toMatchObject({ approver_id: 'appr-2', approver_ids: ['appr-1', 'appr-2'], quorum_threshold: 2 });
  });

  it('creates receipts only for recorded approve decisions and approver rejections, never anything else', async () => {
    const plain = createApprovalService(pool, unsigned);

    const pending = await seedPending();
    const approved = await seedPending();
    expect(await plain.approve({ approverId: 'appr-1', correlationId: approved.correlationId, bindingHash: approved.hash })).toEqual({ kind: 'approved' });
    const rejected = await seedPending();
    expect(await plain.reject({ approverId: 'appr-1', correlationId: rejected.correlationId })).toEqual({ kind: 'rejected' });
    // Third wrong-hash strike rejects the run with PAYLOAD_HASH_MISMATCH: no receipt on the normal path either.
    const struck = await seedPending();
    for (let i = 0; i < 3; i++) {
      expect(await plain.approve({ approverId: 'appr-1', correlationId: struck.correlationId, bindingHash: 'f'.repeat(64) })).toEqual({ kind: 'payload_hash_mismatch' });
    }
    expect((await pool.query('SELECT current_state FROM action_runs WHERE id = $1', [struck.id])).rows[0]).toEqual({ current_state: 'rejected' });
    const expired = await seedPending({ ttlSeconds: 0 });
    await sweepExpiredApprovals(pool, { ...unsigned, sweeperBatchSize: 100, sweeperIntervalMs: 1000, executingStaleSeconds: 60 });
    expect((await pool.query('SELECT current_state FROM action_runs WHERE id = $1', [expired.id])).rows[0]).toEqual({ current_state: 'expired' });

    // Signing off: nothing happens, not even a query.
    const spy = jest.spyOn(pool, 'query');
    expect(await repairMissingReceipts(pool, undefined, 100)).toBe(0);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
    expect(await receiptOf(approved.correlationId)).toBeUndefined();

    await repairMissingReceipts(pool, signing.receiptSigningKeys, 100);
    expect((await receiptOf(approved.correlationId))?.receipt_json).toMatchObject({ decision: 'approved', approver_id: 'appr-1', binding_hash: approved.hash });
    expect((await receiptOf(rejected.correlationId))?.receipt_json).toMatchObject({ decision: 'rejected', approver_id: 'appr-1' });
    expect(await receiptOf(struck.correlationId)).toBeUndefined();
    expect(await receiptOf(pending.correlationId)).toBeUndefined();
    expect(await receiptOf(expired.correlationId)).toBeUndefined();

    // Idempotent: a second pass stores nothing.
    expect(await repairMissingReceipts(pool, signing.receiptSigningKeys, 100)).toBe(0);
  });

  it('two instances repairing at once store each receipt exactly once', async () => {
    const plain = createApprovalService(pool, unsigned);
    const runs = [];
    for (let i = 0; i < 8; i++) {
      const r = await seedPending();
      expect(await plain.approve({ approverId: 'appr-1', correlationId: r.correlationId, bindingHash: r.hash })).toEqual({ kind: 'approved' });
      runs.push(r);
    }
    const other = new Pool({ connectionString: DB_URL, max: 4 });
    try {
      const counts = await Promise.all([
        repairMissingReceipts(pool, signing.receiptSigningKeys, 100),
        repairMissingReceipts(other, signing.receiptSigningKeys, 100),
        repairMissingReceipts(other, signing.receiptSigningKeys, 100),
      ]);
      expect(counts.reduce((a, b) => a + b, 0)).toBe(runs.length);
    } finally {
      await other.end();
    }
    for (const r of runs) {
      const { rows } = await pool.query<StoredRow>('SELECT receipt_json, signature FROM approval_receipts WHERE correlation_id = $1', [r.correlationId]);
      expect(rows).toHaveLength(1);
      expect(verifyReceiptSig(rows[0]!.receipt_json, rows[0]!.signature, PUB)).toBe(true);
    }
  });
});
