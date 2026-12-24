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
import { bindingHash } from '../src/audit/canonical';
import { createApprovalService } from '../src/services/ApprovalService';
import type { Clock } from '../src/clock';
import { randomUUID } from 'node:crypto';
import { adminSeed } from './helpers/adminSeed';
import { appendAuditEvent, loadChain } from '../src/audit/writer';
import { verifyChain } from '../src/audit/chain';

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
const SEED_TOOL        = 'test_write';
const SEED_PAYLOAD_OBJ = { seeded: true } as const;
const SEED_PAYLOAD_STR = JSON.stringify(SEED_PAYLOAD_OBJ);

async function seedPendingRun(opts: {
  actorId?: string;
  hash?: string;
  ttlOffsetMs?: number;
  catalogVersion?: string | null;
  toolName?: string;
}): Promise<{ id: string; correlationId: string; hash: string }> {
  const actorId        = opts.actorId        ?? AGENT_ID;
  const toolName       = opts.toolName       ?? SEED_TOOL;
  const catalogVersion = opts.catalogVersion !== undefined ? opts.catalogVersion : null;
  const idemKey        = uniqueKey();
  const ttlMs          = opts.ttlOffsetMs ?? 5 * 60 * 1000;
  const ttlAt          = new Date(Date.now() + ttlMs);

  // Build AAD covering (actorId, idemKey, toolName, catalogVersion)
  const aad  = makeAad(actorId, idemKey, toolName, catalogVersion);
  // Binding hash covers { v:1, catalog_version, payload, tool_name }
  const hash = opts.hash ?? bindingHash(toolName, catalogVersion, SEED_PAYLOAD_OBJ);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, SEED_PAYLOAD_STR, aad);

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

// adminSeed is imported from ./helpers/adminSeed and bound to this test's pool
const seed = (sql: string, params: unknown[] = []) => adminSeed(pool, sql, params);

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
  process.env.REDACTION_HMAC_KEY = 'approval-redaction-key-32-chars!';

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
      .send({ binding_hash: hash });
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
    expect(res.body.binding_hash).toBe(hash);
    expect(res.body.catalog_version).toBeNull();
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
      .send({ binding_hash: hash });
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

  it('returns 503 and NO payload when detail_viewed audit write fails', async () => {
    const { correlationId } = await seedPendingRun({});

    // Save chain head, then delete it to force batchFlush to throw.
    const { rows: headRows } = await pool.query<{ seq_no: string; event_hash: string }>(
      'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1',
    );
    const savedHead = headRows[0]!;
    await pool.query('DELETE FROM audit_chain_head WHERE id = 1');

    try {
      const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
      expect(res.status).toBe(503);
      expect(res.body.payload).toBeUndefined();

      // No detail_viewed audit row must exist for this run.
      const { rows: auditRows } = await pool.query(
        `SELECT 1 FROM audit_events ae
         JOIN action_runs ar ON ar.id = ae.action_run_id
         WHERE ae.event_type = 'detail_viewed' AND ar.correlation_id = $1`,
        [correlationId],
      );
      expect(auditRows).toHaveLength(0);
    } finally {
      // Restore chain head.
      await pool.query(
        `INSERT INTO audit_chain_head (id, seq_no, event_hash) VALUES (1, $1, $2)
         ON CONFLICT (id) DO UPDATE SET seq_no = $1, event_hash = $2`,
        [savedHead.seq_no, savedHead.event_hash],
      );
    }
  });

  it('each detail view writes one detail_viewed event (N views → N events)', async () => {
    const { correlationId, id } = await seedPendingRun({});
    const app = makeApp();

    for (let i = 1; i <= 3; i++) {
      const res = await request(app).get(`/approval/${correlationId}/detail`).set(approverHeaders());
      expect(res.status).toBe(200);
      const { rows } = await pool.query<{ cnt: string }>(
        `SELECT COUNT(*) AS cnt FROM audit_events WHERE action_run_id = $1 AND event_type = 'detail_viewed'`,
        [id],
      );
      expect(Number(rows[0]!.cnt)).toBe(i);
    }
  });
});

// ---------------------------------------------------------------------------
// POST /approval/:id/approve
// ---------------------------------------------------------------------------
describe('POST /approval/:id/approve', () => {
  it('approves with correct binding hash → 200 approved', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
  });

  it('payload-only sha256 (not binding hash) is rejected on approve → 409 PAYLOAD_HASH_MISMATCH', async () => {
    // Compute the old-style payload-only hash — must NOT work as a binding hash
    const { hashCanonical, canonicalize } = require('../src/audit/canonical');
    const payloadOnlyHash = hashCanonical(canonicalize(SEED_PAYLOAD_OBJ));
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: payloadOnlyHash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_HASH_MISMATCH);
  });

  it('wrong hash → 409 PAYLOAD_HASH_MISMATCH (run rejected)', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: 'b'.repeat(64) });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_HASH_MISMATCH);
  });

  it('self-approval (approver is also actor) → 403 SELF_APPROVAL_FORBIDDEN', async () => {
    const { correlationId, hash } = await seedPendingRun({ actorId: APPROVER_ID });
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe(ReasonCode.SELF_APPROVAL_FORBIDDEN);
  });

  it('expired run → 409 APPROVAL_EXPIRED', async () => {
    const { correlationId, hash } = await seedPendingRun({ ttlOffsetMs: -1 });
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.APPROVAL_EXPIRED);
  });

  it('unknown correlation_id → 404', async () => {
    const res = await request(makeApp())
      .post(`/approval/${randomUUID()}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: 'a'.repeat(64) });
    expect(res.status).toBe(404);
  });

  it('missing binding_hash → 400', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({});
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('binding_hash');
  });

  it('agent token on approve route → 403', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(agentHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(403);
  });

  it('concurrent approve + approve: one succeeds, the other gets 409 STATE_CONFLICT', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const app = makeApp();
    const [r1, r2] = await Promise.all([
      request(app).post(`/approval/${correlationId}/approve`).set(approverHeaders()).send({ binding_hash: hash }),
      request(app).post(`/approval/${correlationId}/approve`).set(approverHeaders()).send({ binding_hash: hash }),
    ]);
    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toContain(200);
    expect(statuses).toContain(409);
    const loser = r1.status === 409 ? r1 : r2;
    expect(loser.body.error).toMatch(/STATE_CONFLICT|INVALID_TRANSITION/);
  });

  it('tampered tool_name in DB makes approve fail closed (PAYLOAD_INTEGRITY_FAILED)', async () => {
    const { correlationId, hash, id } = await seedPendingRun({});
    // Tamper the tool_name in DB — the stored AAD was built with 'test_write',
    // so decryption with 'tampered_tool' in AAD will fail the GCM auth tag.
    await seed(`UPDATE action_runs SET tool_name = 'tampered_tool' WHERE id = $1`, [id]);
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_INTEGRITY_FAILED);
  });

  it('tampered catalog_version in DB makes approve fail closed (PAYLOAD_INTEGRITY_FAILED)', async () => {
    const { correlationId, hash, id } = await seedPendingRun({});
    // catalog_version was null at seed time; changing it means AAD mismatch on decrypt.
    await seed(`UPDATE action_runs SET catalog_version = 'injected-v9' WHERE id = $1`, [id]);
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_INTEGRITY_FAILED);
  });

  it('CATALOG_CHANGED: approve fails when active catalogVersion differs from run catalogVersion', async () => {
    // Seed run with catalogVersion 'v1.0'
    const { correlationId, hash } = await seedPendingRun({ catalogVersion: 'v1.0' });
    // The config loaded for makeApp has no catalogVersion (undefined ≠ 'v1.0')
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.CATALOG_CHANGED);
    // Run must now be in 'failed' state
    const { rows } = await pool.query<{ current_state: string }>(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1', [correlationId]);
    expect(rows[0]!.current_state).toBe('failed');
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
    await seed(`UPDATE action_runs SET current_state = 'rejected' WHERE correlation_id = $1`, [correlationId]);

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
// Rejection note: POST /approval/:id/reject → GET /actions/:id/result
// ---------------------------------------------------------------------------
describe('rejection_note', () => {
  async function rejectedEventMeta(correlationId: string): Promise<Record<string, unknown>> {
    const { rows } = await pool.query<{ metadata: Record<string, unknown> }>(
      `SELECT ae.metadata FROM audit_events ae
       JOIN action_runs ar ON ar.id = ae.action_run_id
       WHERE ar.correlation_id = $1 AND ae.event_type = 'rejected'`,
      [correlationId],
    );
    expect(rows).toHaveLength(1);
    return rows[0]!.metadata;
  }

  it('stores a trimmed note in the rejected audit event and returns it to the agent; chain still verifies', async () => {
    const { correlationId } = await seedPendingRun({});
    const app = makeApp();

    const rej = await request(app)
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({ rejection_note: '  Wrong repo, use staging.  ' });
    expect(rej.status).toBe(200);

    const meta = await rejectedEventMeta(correlationId);
    expect(meta['rejection_note']).toBe('Wrong repo, use staging.');
    // Machine reason code stays separate from the human note.
    expect(meta['reason']).not.toBe('Wrong repo, use staging.');

    const result = await request(app).get(`/actions/${correlationId}/result`).set(agentHeaders());
    expect(result.status).toBe(200);
    expect(result.body.state).toBe('rejected');
    expect(result.body.rejection_note).toBe('Wrong repo, use staging.');

    const client = await pool.connect();
    try {
      expect(verifyChain(await loadChain(client), config.auditHmacKeys)).toMatchObject({ valid: true });
    } finally { client.release(); }
  });

  it('reject with empty body object → no note stored or returned', async () => {
    const { correlationId } = await seedPendingRun({});
    const app = makeApp();

    const rej = await request(app).post(`/approval/${correlationId}/reject`).set(approverHeaders()).send({});
    expect(rej.status).toBe(200);

    expect(await rejectedEventMeta(correlationId)).not.toHaveProperty('rejection_note');
    const result = await request(app).get(`/actions/${correlationId}/result`).set(agentHeaders());
    expect(result.status).toBe(200);
    expect(result.body).not.toHaveProperty('rejection_note');
  });

  it('reject with no request body at all → 200, no note', async () => {
    const { correlationId } = await seedPendingRun({});
    const rej = await request(makeApp()).post(`/approval/${correlationId}/reject`).set(approverHeaders());
    expect(rej.status).toBe(200);
    expect(await rejectedEventMeta(correlationId)).not.toHaveProperty('rejection_note');
  });

  it('whitespace-only note is treated as no note', async () => {
    const { correlationId } = await seedPendingRun({});
    const rej = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({ rejection_note: '   \n\t ' });
    expect(rej.status).toBe(200);
    expect(await rejectedEventMeta(correlationId)).not.toHaveProperty('rejection_note');
  });

  it('exactly 500 chars → accepted', async () => {
    const { correlationId } = await seedPendingRun({});
    const rej = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({ rejection_note: 'x'.repeat(500) });
    expect(rej.status).toBe(200);
  });

  it.each([
    ['too long (501 chars)', 'x'.repeat(501)],
    ['non-string', 42],
    ['object', { text: 'hi' }],
    ['NUL byte', 'bad\u0000note'],
    ['lone surrogate', 'bad\uD800note'],
  ])('%s → 400 INVALID_FIELD and run stays pending', async (_label, note) => {
    const { correlationId } = await seedPendingRun({});
    const rej = await request(makeApp())
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({ rejection_note: note });
    expect(rej.status).toBe(400);
    expect(rej.body).toMatchObject({ error: 'INVALID_FIELD', field: 'rejection_note' });

    const { rows } = await pool.query<{ current_state: string }>(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1', [correlationId]);
    expect(rows[0]!.current_state).toBe('pending_approval');
  });

  it('reason_code comes from the last state transition, not later non-state events', async () => {
    const { id, correlationId, hash } = await seedPendingRun({});
    const app = makeApp();

    const rej = await request(app).post(`/approval/${correlationId}/reject`).set(approverHeaders());
    expect(rej.status).toBe(200);

    const before = await request(app).get(`/actions/${correlationId}/result`).set(agentHeaders());
    expect(before.body.reason_code).toBe(ReasonCode.REJECTED_BY_APPROVER);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const [eventType, metadata] of [
        ['receipt_write_failed', { error: 'simulated' }],
        ['approval_hash_mismatch', { approver_id: APPROVER_ID }],
      ] as const) {
        await appendAuditEvent(client, {
          actionRunId: id, eventType, actorId: APPROVER_ID,
          toolName: SEED_TOOL, payloadHash: hash, metadata,
        }, config.auditHmacKeys);
      }
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally { client.release(); }

    const after = await request(app).get(`/actions/${correlationId}/result`).set(agentHeaders());
    expect(after.status).toBe(200);
    expect(after.body.state).toBe('rejected');
    expect(after.body.reason_code).toBe(ReasonCode.REJECTED_BY_APPROVER);
  });

  it('another agent cannot read the result (or the note)', async () => {
    const { correlationId } = await seedPendingRun({ actorId: 'some-other-agent' });
    const app = makeApp();
    const rej = await request(app)
      .post(`/approval/${correlationId}/reject`)
      .set(approverHeaders())
      .send({ rejection_note: 'private to the proposing agent' });
    expect(rej.status).toBe(200);

    // agentHeaders() authenticates as AGENT_ID, not the run's actor.
    const result = await request(app).get(`/actions/${correlationId}/result`).set(agentHeaders());
    expect(result.status).toBe(404);
    expect(JSON.stringify(result.body)).not.toContain('private to the proposing agent');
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
    await seed(`UPDATE action_runs SET current_state = 'blocked' WHERE correlation_id = $1`, [correlationId]);
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.INVALID_TRANSITION);
  });
});

// ---------------------------------------------------------------------------
// binding_hash normalisation (uppercase → lowercase)
// ---------------------------------------------------------------------------
describe('POST /approval/:id/approve — binding_hash normalisation', () => {
  it('uppercase correct hash is accepted and results in 200 approved', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const upperHash = hash.toUpperCase();
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: upperHash });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
  });
});

// ---------------------------------------------------------------------------
// detail route: tamper tests
// ---------------------------------------------------------------------------
describe('GET /approval/:id/detail — integrity checks', () => {
  it('tampered tool_name in DB makes detail fail closed (PAYLOAD_INTEGRITY_FAILED)', async () => {
    const { correlationId, id } = await seedPendingRun({});
    await seed(`UPDATE action_runs SET tool_name = 'tampered_tool' WHERE id = $1`, [id]);
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    // decrypt fails (wrong AAD) → 500 internal; or integrity_failed → 409
    // Either way, not 200
    expect([409, 500]).toContain(res.status);
  });

  it('tampered catalog_version in DB makes detail fail closed', async () => {
    const { correlationId, id } = await seedPendingRun({});
    await seed(`UPDATE action_runs SET catalog_version = 'injected' WHERE id = $1`, [id]);
    const res = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    expect([409, 500]).toContain(res.status);
  });
});

// ---------------------------------------------------------------------------
// Item 1: fail-closed integrity in approve — missing ciphertext / key_id
// ---------------------------------------------------------------------------
describe('POST /approval/:id/approve — fail-closed integrity (missing ciphertext)', () => {
  it('wiping payload_encrypted on a pending run → 409 PAYLOAD_INTEGRITY_FAILED (run not approved)', async () => {
    const { correlationId, hash, id } = await seedPendingRun({});
    await seed(`UPDATE action_runs SET payload_encrypted = NULL WHERE id = $1`, [id]);
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_INTEGRITY_FAILED);
    // Run must remain in pending_approval (not approved)
    const { rows } = await pool.query<{ current_state: string }>(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1', [correlationId]);
    expect(rows[0]!.current_state).toBe('pending_approval');
  });

  it('wrong payload_key_id in DB (key not in key ring) → approve fails closed (PAYLOAD_INTEGRITY_FAILED)', async () => {
    // payload_key_id is NOT NULL in the schema, so the fallback `payload_key_id ?? activeKeyId`
    // only applies at the code level.  This test proves that a stored key_id pointing to a
    // non-existent key causes a fail-closed integrity error — the ciphertext is NOT decryptable.
    const { correlationId, hash, id } = await seedPendingRun({});
    await seed(`UPDATE action_runs SET payload_key_id = 'unknown-key' WHERE id = $1`, [id]);
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_INTEGRITY_FAILED);
  });
});

// ---------------------------------------------------------------------------
// Item 2: idempotent retry after a catalog change must NOT be a mismatch
// ---------------------------------------------------------------------------
describe('POST /actions — idempotent replay after catalog change', () => {
  it('same key + same tool + same payload after catalog change → idempotent replay, zero mismatch events', async () => {
    const idemKey = uniqueKey();
    const payload = { x: 1 };

    const originalVersion = config.catalogVersion;
    try {
      // Propose under catalog 'v1.0'
      config.catalogVersion = 'v1.0';
      const r1 = await request(makeApp())
        .post('/actions')
        .set(agentHeaders())
        .send({ idempotency_key: idemKey, tool_name: 'test_write', payload });
      expect(r1.status).toBe(202);
      const correlationId = r1.body.correlation_id as string;

      // Switch to catalog 'v2.0'
      config.catalogVersion = 'v2.0';

      // Retry identically — must be idempotent, not a mismatch
      const r2 = await request(makeApp())
        .post('/actions')
        .set(agentHeaders())
        .send({ idempotency_key: idemKey, tool_name: 'test_write', payload });
      // Idempotent replays always return 200 (not 202) with the existing run's status
      expect(r2.status).toBe(200);
      expect(r2.body.correlation_id).toBe(correlationId);

      // No idempotency_mismatch events for this run
      const { rows } = await pool.query<{ cnt: string }>(
        `SELECT COUNT(*) AS cnt FROM audit_events
         WHERE event_type = 'idempotency_mismatch'
           AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
        [correlationId],
      );
      expect(Number(rows[0]!.cnt)).toBe(0);
    } finally {
      config.catalogVersion = originalVersion;
    }
  });

  it('same key with different payload after catalog change → 409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH', async () => {
    const idemKey = uniqueKey();

    const originalVersion = config.catalogVersion;
    try {
      config.catalogVersion = 'v1.0';
      const r1 = await request(makeApp())
        .post('/actions')
        .set(agentHeaders())
        .send({ idempotency_key: idemKey, tool_name: 'test_write', payload: { x: 1 } });
      expect(r1.status).toBe(202);

      config.catalogVersion = 'v2.0';

      const r2 = await request(makeApp())
        .post('/actions')
        .set(agentHeaders())
        .send({ idempotency_key: idemKey, tool_name: 'test_write', payload: { x: 999 } });
      expect(r2.status).toBe(409);
      expect(r2.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH);
    } finally {
      config.catalogVersion = originalVersion;
    }
  });
});

// ---------------------------------------------------------------------------
// Regression: different tool_name with same key and payload must be a mismatch
// (fix for 55ab918 where ex.tool_name was used instead of incoming toolName)
// ---------------------------------------------------------------------------
describe('POST /actions — different tool_name with same key is always a mismatch', () => {
  it('propose test_read with key K, then test_write with same key + same payload → 409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH', async () => {
    const idemKey = uniqueKey();

    // Propose with test_read
    const r1 = await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: idemKey, tool_name: 'test_read', payload: { q: 1 } });
    expect([200, 202]).toContain(r1.status);
    const correlationId = r1.body.correlation_id as string;

    // Retry with a DIFFERENT tool name but same key and same payload → must be 409
    const r2 = await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: idemKey, tool_name: 'test_write', payload: { q: 1 } });
    expect(r2.status).toBe(409);
    expect(r2.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH);

    // Exactly one idempotency_mismatch audit event was written for this run
    const { rows: evtRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'idempotency_mismatch'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId],
    );
    expect(Number(evtRows[0]!.cnt)).toBe(1);

    // No new action_runs row was created for the second (mismatched) attempt
    const { rows: runRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2`,
      [AGENT_ID, idemKey],
    );
    expect(Number(runRows[0]!.cnt)).toBe(1);

    // Verify: same key + same tool + same payload (without catalog change) is still idempotent
    const r3 = await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: idemKey, tool_name: 'test_read', payload: { q: 1 } });
    expect(r3.status).toBe(200);
    expect(r3.body.correlation_id).toBe(correlationId);
  });
});

// ---------------------------------------------------------------------------
// detail_viewed audit event
// ---------------------------------------------------------------------------
describe('GET /approval/:id/detail — detail_viewed audit event', () => {
  it('first read on a pending run writes one detail_viewed event', async () => {
    const { correlationId, id } = await seedPendingRun({});
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/detail`)
      .set(approverHeaders());
    expect(res.status).toBe(200);

    const { rows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'detail_viewed' AND action_run_id = $1`,
      [id],
    );
    expect(Number(rows[0]!.cnt)).toBe(1);
  });

  it('detail_viewed event is not written for non-pending_approval runs', async () => {
    const { correlationId, hash, id } = await seedPendingRun({});
    const app = makeApp();

    // Approve it first
    await request(app)
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });

    // Now detail is not served (run is approved, returns 404)
    const res = await request(app)
      .get(`/approval/${correlationId}/detail`)
      .set(approverHeaders());
    expect(res.status).toBe(404);

    // No detail_viewed event should have been written
    const { rows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'detail_viewed' AND action_run_id = $1`,
      [id],
    );
    expect(Number(rows[0]!.cnt)).toBe(0);
  });

  it('detail_viewed metadata carries approver_id', async () => {
    const { correlationId, id } = await seedPendingRun({});
    await request(makeApp())
      .get(`/approval/${correlationId}/detail`)
      .set(approverHeaders());

    const { rows } = await pool.query<{ metadata: Record<string, unknown> }>(
      `SELECT metadata FROM audit_events
       WHERE event_type = 'detail_viewed' AND action_run_id = $1`,
      [id],
    );
    expect(rows[0]).toBeDefined();
    expect(rows[0]!.metadata['approver_id']).toBe(APPROVER_ID);
  });
});

// ---------------------------------------------------------------------------
// Item 4: getDetail integrity — tampered payload_hash
// ---------------------------------------------------------------------------
describe('GET /approval/:id/detail — payload_hash tamper detected', () => {
  it('UPDATE payload_hash to a different valid hex value → 409 PAYLOAD_INTEGRITY_FAILED', async () => {
    const { correlationId, hash, id } = await seedPendingRun({});
    // Replace stored hash with a valid 64-hex string that is NOT the real hash
    const tampered = hash.replace(/^./, hash[0] === 'a' ? 'b' : 'a');
    await seed(`UPDATE action_runs SET payload_hash = $1 WHERE id = $2`, [tampered, id]);
    const res = await request(makeApp())
      .get(`/approval/${correlationId}/detail`)
      .set(approverHeaders());
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_INTEGRITY_FAILED);
  });
});

// ---------------------------------------------------------------------------
// Clock regression: approve service stamps audit timestamp AFTER the
// audit_chain_head FOR UPDATE lock, not before.
//
// Design: connection A holds the chain-head lock for ~200ms. Connection B
// (via the approve service) must block at the FOR UPDATE inside batchFlush.
// The spy clock records Date.now() when now() is called; that call must
// happen >= the moment A releases the lock.
//
// If repository.ts or the service ever read the clock before that lock is
// acquired, the spy would fire early and the assertion would fail.
// ---------------------------------------------------------------------------
describe('ApprovalService.approve — audit timestamp taken after chain-head lock', () => {
  it('spy clock records call time >= lock release time', async () => {
    // Seed a valid pending run that will pass integrity and catalog checks.
    const { correlationId, hash } = await seedPendingRun({});

    // Connection A: grab the chain-head FOR UPDATE and hold it.
    const cA = await pool.connect();
    await cA.query('BEGIN');
    await cA.query('SELECT seq_no FROM audit_chain_head WHERE id = 1 FOR UPDATE');

    // Set up spy clock.
    let spyCalledAt: number | undefined;
    const spyClock: Clock = {
      now: () => {
        spyCalledAt = Date.now();
        return new Date(spyCalledAt);
      },
    };

    // Connection B: run the full approve service path; it will block on the
    // chain-head lock inside batchFlush.
    const service = createApprovalService(pool, config, spyClock);
    const approvePromise = service.approve({
      approverId: APPROVER_ID,
      correlationId,
      bindingHash: hash,
    });

    // Hold the lock for 200ms, then release and record the moment.
    await new Promise<void>(resolve => setTimeout(resolve, 200));
    const releaseTime = Date.now();
    await cA.query('ROLLBACK');
    cA.release();

    const result = await approvePromise;
    expect(result.kind).toBe('approved');
    expect(spyCalledAt).toBeDefined();
    expect(spyCalledAt!).toBeGreaterThanOrEqual(releaseTime);
  }, 10000);
});

// ---------------------------------------------------------------------------
// Approval hash mismatch: 3-strike soft rejection
// ---------------------------------------------------------------------------
describe('POST /approval/:id/approve — 3-strike hash mismatch', () => {
  const WRONG_HASH = 'b'.repeat(64);

  it('1st mismatch: run stays pending_approval, audit event written, 409 returned', async () => {
    const { correlationId } = await seedPendingRun({});
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: WRONG_HASH });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.PAYLOAD_HASH_MISMATCH);

    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE correlation_id = $1`, [correlationId]);
    expect(rows[0]!.current_state).toBe('pending_approval');

    const { rows: evtRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'approval_hash_mismatch'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(Number(evtRows[0]!.cnt)).toBe(1);
  });

  it('2nd mismatch: run stays pending_approval, 2 mismatch events', async () => {
    const { correlationId } = await seedPendingRun({});
    const app = makeApp();
    for (let i = 0; i < 2; i++) {
      await request(app)
        .post(`/approval/${correlationId}/approve`)
        .set(approverHeaders())
        .send({ binding_hash: WRONG_HASH });
    }

    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE correlation_id = $1`, [correlationId]);
    expect(rows[0]!.current_state).toBe('pending_approval');

    const { rows: evtRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'approval_hash_mismatch'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(Number(evtRows[0]!.cnt)).toBe(2);
  });

  it('3rd mismatch: run transitions to rejected, audit events = 3 mismatch + 1 rejected', async () => {
    const { correlationId } = await seedPendingRun({});
    const app = makeApp();
    for (let i = 0; i < 3; i++) {
      const res = await request(app)
        .post(`/approval/${correlationId}/approve`)
        .set(approverHeaders())
        .send({ binding_hash: WRONG_HASH });
      expect(res.status).toBe(409);
      expect(res.body.error).toBe(ReasonCode.PAYLOAD_HASH_MISMATCH);
    }

    const { rows } = await pool.query<{ current_state: string }>(
      `SELECT current_state FROM action_runs WHERE correlation_id = $1`, [correlationId]);
    expect(rows[0]!.current_state).toBe('rejected');

    const { rows: mismatchRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'approval_hash_mismatch'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(Number(mismatchRows[0]!.cnt)).toBe(3);

    const { rows: rejectedRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'rejected'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)
         AND metadata->>'reason' = $2`,
      [correlationId, ReasonCode.PAYLOAD_HASH_MISMATCH]);
    expect(Number(rejectedRows[0]!.cnt)).toBe(1);

    // The rejected event must carry metadata.strikes = 3
    const { rows: strikeMeta } = await pool.query<{ metadata: Record<string, unknown> }>(
      `SELECT metadata FROM audit_events
       WHERE event_type = 'rejected'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(strikeMeta[0]!.metadata['strikes']).toBe(3);
  });

  it('correct hash after 2 strikes approves the run', async () => {
    const { correlationId, hash } = await seedPendingRun({});
    const app = makeApp();

    // Two wrong hashes
    for (let i = 0; i < 2; i++) {
      await request(app)
        .post(`/approval/${correlationId}/approve`)
        .set(approverHeaders())
        .send({ binding_hash: WRONG_HASH });
    }

    // Correct hash on 3rd attempt
    const res = await request(app)
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
  });

  it('5 concurrent wrong-hash approvals: exactly 3 mismatch events, 1 rejected event', async () => {
    const { correlationId } = await seedPendingRun({});
    const app = makeApp();

    await Promise.all(
      Array.from({ length: 5 }, () =>
        request(app)
          .post(`/approval/${correlationId}/approve`)
          .set(approverHeaders())
          .send({ binding_hash: WRONG_HASH }),
      ),
    );

    const { rows: mismatchRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'approval_hash_mismatch'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(Number(mismatchRows[0]!.cnt)).toBe(3);

    const { rows: rejectedRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'rejected'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(Number(rejectedRows[0]!.cnt)).toBe(1);
  }, 15_000);

  it('expired run with wrong hash expires (not a strike)', async () => {
    const { correlationId } = await seedPendingRun({ ttlOffsetMs: -1000 });
    const res = await request(makeApp())
      .post(`/approval/${correlationId}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: WRONG_HASH });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.APPROVAL_EXPIRED);

    const { rows: mismatchRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE event_type = 'approval_hash_mismatch'
         AND action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)`,
      [correlationId]);
    expect(Number(mismatchRows[0]!.cnt)).toBe(0);
  });
});
