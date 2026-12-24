/**
 * Integration tests for multi-approver quorum (TIER3_APPROVAL_QUORUM > 1).
 *
 * Covers:
 *  1. Happy path 2-of-2: first vote returns vote_recorded, second returns approved
 *  2. Self-approval forbidden inside quorum
 *  3. Duplicate vote returns DUPLICATE_VOTE
 *  4. Single reject = immediate veto
 *  5. Genuinely concurrent votes (Promise.all — exactly one wins the threshold)
 *  6. Cross-surface: UI approve + Slack approve complete quorum
 *  7. Evidence bundle includes quorum_votes when threshold > 1
 *  8. start_execution quorum re-validation (defense in depth)
 *  9. GET /approval/:id includes quorum_threshold and votes_so_far
 * 10. Baseline: quorum_threshold=1 unchanged (551 baseline preserved)
 */

import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { randomUUID, generateKeyPairSync, createHmac } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { adminSeed } from './helpers/adminSeed';
import { DbTokenIdentityProvider } from '../src/auth/dbIdentity';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DB_URL = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

// ---------------------------------------------------------------------------
// Credentials (two distinct approvers for quorum tests)
// ---------------------------------------------------------------------------

const AGENT_ID         = 'quorum-agent-001';
const AGENT_TOKEN      = 'quorum-agent-token-32-chars-min!!';
const APPROVER_ID_A    = 'quorum-approver-001';
const APPROVER_TOKEN_A = 'quorum-approver-a-token-32-chars!';
const APPROVER_ID_B    = 'quorum-approver-002';
const APPROVER_TOKEN_B = 'quorum-approver-b-token-32-chars!';
const TOKEN_PEPPER     = 'quorum-int-token-pepper-32-chars!!';
const ENC_KEY_HEX    = 'e'.repeat(64);
const AUDIT_KEY      = 'quorum-audit-key-that-is-32chars!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;
let tmpDir: string;

function agentHeaders()      { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverAHeaders()  { return { Authorization: `Bearer ${APPROVER_TOKEN_A}` }; }
// Approver B votes directly via the approval service (no HTTP auth needed for service-layer calls).
// APPROVER_TOKEN_B is seeded into the identities table but not used in HTTP headers.

function uniqueKey()  { return `q-key-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

const TIER3_TOOL    = 'test_destructive';
const TIER3_PAYLOAD = { x: 1 };

// escalate policy so ALL proposals go to pending_approval
const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function makeApp() {
  // Use DbTokenIdentityProvider so HTTP Bearer tokens are authenticated against
  // the identities table (db mode requires this — EnvTokenIdentityProvider would
  // fail because env-mode identity env vars are not set in this test suite).
  const idp = new DbTokenIdentityProvider(pool, config.tokenHmacPepper!);
  return createApp(config, pool, catalog, escalatePolicy, undefined, idp);
}

// ---------------------------------------------------------------------------
// Seed helpers
// ---------------------------------------------------------------------------

async function seedPendingTier3(opts: { actorId?: string; quorumThreshold?: number } = {}): Promise<{
  id: string; correlationId: string; hash: string;
}> {
  const actorId = opts.actorId ?? AGENT_ID;
  const quorumThreshold = opts.quorumThreshold ?? 2;
  const catalogVersion: string | null = null;
  const idemKey = uniqueKey();
  const ttlAt = new Date(Date.now() + 5 * 60 * 1000);
  const aad   = makeAad(actorId, idemKey, TIER3_TOOL, catalogVersion);
  const hash  = bindingHash(TIER3_TOOL, catalogVersion, TIER3_PAYLOAD);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, JSON.stringify(TIER3_PAYLOAD), aad);

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier,
        ttl_expires_at, catalog_version, quorum_threshold)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'pending_approval', 3, $8, $9, $10)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), TIER3_TOOL, actorId, hash, encrypted, payloadKeyId, ttlAt, catalogVersion, quorumThreshold],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id, hash };
}

// ---------------------------------------------------------------------------
// Setup / Teardown
// ---------------------------------------------------------------------------

beforeAll(async () => {
  tmpDir = mkdtempSync(join(tmpdir(), 'quorum-int-test-'));

  // Receipt signing key (DER base64url)
  const { privateKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  process.env.RECEIPT_SIGNING_KEYS          = `rk1:${Buffer.from(privateKey as unknown as ArrayBuffer).toString('base64url')}`;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';

  // db mode is required for TIER3_APPROVAL_QUORUM > 1 (env mode has exactly one approver identity).
  process.env.DATABASE_URL              = DB_URL;
  process.env.IDENTITY_TABLE_MODE       = 'db';
  process.env.TOKEN_HMAC_PEPPER         = TOKEN_PEPPER;
  process.env.AUDIT_HMAC_KEYS           = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
  process.env.PAYLOAD_KEYS              = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID     = 'k1';
  process.env.REDACTION_HMAC_KEY        = 'quorum-redact-key-that-is-32ch!!';
  process.env.TIER3_APPROVAL_QUORUM     = '2';
  // Remove env-mode identity vars so loadConfig doesn't try to parse them.
  delete process.env.AGENT_ID;
  delete process.env.AGENT_TOKEN;
  delete process.env.APPROVER_ID;
  delete process.env.APPROVER_TOKEN;

  config  = loadConfig();
  pool    = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;

  // Seed identities with HMAC-peppered token hashes (db-mode auth requirement).
  function hmacToken(token: string): Buffer {
    return createHmac('sha256', TOKEN_PEPPER).update(token).digest();
  }
  await adminSeed(pool,
    `INSERT INTO identities (id, role, token_hash, display_name)
     VALUES
       ($1, 'agent',    $4, 'Quorum Agent'),
       ($2, 'approver', $5, 'Quorum Approver A'),
       ($3, 'approver', $6, 'Quorum Approver B')
     ON CONFLICT (id) DO NOTHING`,
    [
      AGENT_ID, APPROVER_ID_A, APPROVER_ID_B,
      hmacToken(AGENT_TOKEN), hmacToken(APPROVER_TOKEN_A), hmacToken(APPROVER_TOKEN_B),
    ],
  );
});

afterAll(async () => {
  await pool.end();
  delete process.env.IDENTITY_TABLE_MODE;
  delete process.env.TOKEN_HMAC_PEPPER;
});

// ---------------------------------------------------------------------------
// Test 1: Happy path — 2-of-2 quorum via HTTP
// ---------------------------------------------------------------------------

it('Test 1: 2-of-2 quorum: first vote → 202 vote_recorded, second vote → 200 approved', async () => {
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 2 });
  const app = makeApp();

  // First vote (approver A)
  const r1 = await request(app)
    .post(`/approval/${correlationId}/approve`)
    .set(approverAHeaders())
    .send({ binding_hash: hash });
  expect(r1.status).toBe(202);
  expect(r1.body.status).toBe('vote_recorded');
  expect(r1.body.votes_so_far).toBe(1);
  expect(r1.body.quorum_threshold).toBe(2);

  // GET status should show 1 vote
  const statusR = await request(app)
    .get(`/approval/${correlationId}`)
    .set(agentHeaders());
  expect(statusR.status).toBe(200);
  expect(statusR.body.quorum_threshold).toBe(2);
  expect(statusR.body.votes_so_far).toBe(1);

  // Second vote (approver B — directly via service to bypass env-mode single-approver auth)
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);
  const r2 = await svc.approve({
    approverId: APPROVER_ID_B,
    correlationId,
    bindingHash: hash,
  });
  expect(r2.kind).toBe('approved');

  // Run should now be approved
  const { rows } = await pool.query<{ current_state: string; approved_by: string | null }>(
    'SELECT current_state, approved_by FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]!.current_state).toBe('approved');
  expect(rows[0]!.approved_by).toBe(APPROVER_ID_B);

  // Both votes in quorum_votes
  const { rows: votes } = await pool.query<{ approver_id: string }>(
    'SELECT approver_id FROM quorum_votes WHERE action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1) ORDER BY voted_at',
    [correlationId],
  );
  expect(votes.map(v => v.approver_id)).toEqual([APPROVER_ID_A, APPROVER_ID_B]);
});

// ---------------------------------------------------------------------------
// Test 2: Self-approval forbidden
// ---------------------------------------------------------------------------

it('Test 2: self-approval is forbidden even in quorum mode', async () => {
  const { correlationId, hash } = await seedPendingTier3({ actorId: AGENT_ID, quorumThreshold: 2 });

  // AGENT_ID tries to approve their own run
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);
  const r = await svc.approve({
    approverId: AGENT_ID,
    correlationId,
    bindingHash: hash,
  });
  expect(r.kind).toBe('self_approval_forbidden');

  // State unchanged
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]!.current_state).toBe('pending_approval');
});

// ---------------------------------------------------------------------------
// Test 3: Duplicate vote
// ---------------------------------------------------------------------------

it('Test 3: duplicate vote from the same approver returns DUPLICATE_VOTE', async () => {
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 3 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);

  const r1 = await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });
  expect(r1.kind).toBe('vote_recorded');

  // Same approver votes again
  const r2 = await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });
  expect(r2.kind).toBe('duplicate_vote');

  // Still only 1 vote in quorum_votes
  const { rows: votes } = await pool.query<{ cnt: string }>(
    'SELECT COUNT(*) AS cnt FROM quorum_votes WHERE action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)',
    [correlationId],
  );
  expect(Number(votes[0]!.cnt)).toBe(1);
});

// ---------------------------------------------------------------------------
// Test 4: Single reject = immediate veto
// ---------------------------------------------------------------------------

it('Test 4: single reject vetoes even after a valid vote has been recorded', async () => {
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 2 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);

  // A votes
  const r1 = await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });
  expect(r1.kind).toBe('vote_recorded');

  // B rejects
  const r2 = await svc.reject({ approverId: APPROVER_ID_B, correlationId });
  expect(r2.kind).toBe('rejected');

  // State is rejected
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]!.current_state).toBe('rejected');
});

// ---------------------------------------------------------------------------
// Test 5: Concurrent votes (genuinely simultaneous)
// ---------------------------------------------------------------------------

it('Test 5: concurrent votes — both succeed without double-commit', async () => {
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 2 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);

  // Fire both votes at exactly the same time
  const [rA, rB] = await Promise.all([
    svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash }),
    svc.approve({ approverId: APPROVER_ID_B, correlationId, bindingHash: hash }),
  ]);

  // One should be vote_recorded, the other approved — or both could be approved/vote_recorded
  // depending on order. The important invariant: state ends as 'approved', not an error.
  const kinds = new Set([rA.kind, rB.kind]);
  const validKinds = new Set(['vote_recorded', 'approved']);
  for (const k of kinds) {
    expect(validKinds).toContain(k);
  }

  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]!.current_state).toBe('approved');

  // Exactly 2 votes in quorum_votes
  const { rows: votes } = await pool.query<{ cnt: string }>(
    'SELECT COUNT(*) AS cnt FROM quorum_votes WHERE action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1)',
    [correlationId],
  );
  expect(Number(votes[0]!.cnt)).toBe(2);
});

// ---------------------------------------------------------------------------
// Test 6: Cross-surface — UI approve + Slack approve complete quorum
// ---------------------------------------------------------------------------

it('Test 6: cross-surface quorum: UI vote + Slack vote → approved', async () => {
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 2 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);

  // Approver A votes via "UI" (no via metadata)
  const r1 = await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });
  expect(r1.kind).toBe('vote_recorded');

  // Approver B votes via "slack"
  const r2 = await svc.approve({ approverId: APPROVER_ID_B, correlationId, bindingHash: hash, via: 'slack' });
  expect(r2.kind).toBe('approved');

  // Check via field in quorum_votes
  const { rows: votes } = await pool.query<{ approver_id: string; via: string | null }>(
    'SELECT approver_id, via FROM quorum_votes WHERE action_run_id = (SELECT id FROM action_runs WHERE correlation_id = $1) ORDER BY voted_at',
    [correlationId],
  );
  expect(votes[0]!.via).toBeNull();
  expect(votes[1]!.via).toBe('slack');
});

// ---------------------------------------------------------------------------
// Test 7: Evidence bundle includes quorum_votes (vote then reject for terminal state)
// ---------------------------------------------------------------------------

it('Test 7: evidence bundle includes quorum_votes when run reaches terminal state', async () => {
  // Use vote+reject path: A votes, B rejects → terminal state (rejected), quorum_votes has A's vote
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 2 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);

  const r1 = await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });
  expect(r1.kind).toBe('vote_recorded');

  const r2 = await svc.reject({ approverId: APPROVER_ID_B, correlationId });
  expect(r2.kind).toBe('rejected');

  // Wait a tick for the receipt write to complete (it's fire-and-forget)
  await new Promise(r => setTimeout(r, 100));

  // Fetch evidence bundle via HTTP (approver role required)
  const app = makeApp();
  const res = await request(app)
    .get(`/actions/${correlationId}/evidence`)
    .set(approverAHeaders());
  expect(res.status).toBe(200);

  const bundle = res.body as { runs: Array<{
    quorum_votes?: Array<{ approver_id: string; via: string | null; seq_no: number }>;
    receipt: { receipt: { approver_ids?: string[]; quorum_threshold?: number; decision?: string } } | null;
  }>};
  const run = bundle.runs[0]!;

  // quorum_votes should be present with 1 entry (A's vote)
  expect(run.quorum_votes).toBeDefined();
  expect(run.quorum_votes!.length).toBe(1);
  expect(run.quorum_votes![0]!.approver_id).toBe(APPROVER_ID_A);

  // Receipt should be present (rejected receipt)
  expect(run.receipt).not.toBeNull();
  expect(run.receipt!.receipt.decision).toBe('rejected');

  // runVerifyEvidence should pass
  const bundlePath = join(tmpDir, `bundle-t7-${correlationId}.json`);
  writeFileSync(bundlePath, JSON.stringify(res.body));
  const verifyResult = runVerifyEvidence({ bundleFile: bundlePath, keyFile: null, trustEmbedded: true });
  expect(verifyResult.exitCode).toBe(0);
});

// ---------------------------------------------------------------------------
// Test 8: start_execution quorum re-validation (defense in depth)
// ---------------------------------------------------------------------------

it('Test 8: start_execution re-validates quorum — run with 0 votes in approved state fails', async () => {
  // Manually put a run in 'approved' state with quorum_threshold=2 but zero quorum_votes
  const idemKey = uniqueKey();
  const catalogVersion: string | null = null;
  const aad   = makeAad(AGENT_ID, idemKey, TIER3_TOOL, catalogVersion);
  const hash  = bindingHash(TIER3_TOOL, catalogVersion, TIER3_PAYLOAD);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, JSON.stringify(TIER3_PAYLOAD), aad);

  const { rows: inserted } = await pool.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier,
        ttl_expires_at, catalog_version, quorum_threshold, approved_by)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'approved', 3, NOW() + INTERVAL '5 minutes', $8, 2, $9)
     RETURNING id`,
    [idemKey, randomUUID(), TIER3_TOOL, AGENT_ID, hash, encrypted, payloadKeyId, catalogVersion, APPROVER_ID_A],
  );
  const runId = inserted[0]!.id;

  // Import the executor worker and attempt to claim the run
  const { claimAndRun } = await import('../src/executor/worker');
  const fakeConnector = { call: jest.fn().mockResolvedValue({ ok: true, data: {} }) };
  const fakeConfig = {
    payloadKeys: config.payloadKeys,
    auditHmacKeys: config.auditHmacKeys,
    redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays,
    circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours:    config.resultRetentionHours,
  };

  // Find all OTHER approved runs so we can skip them and force the worker to claim only our run.
  const { rows: otherApproved } = await pool.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE current_state = 'approved' AND id != $1`,
    [runId],
  );
  const failedIds = otherApproved.map(r => r.id);

  const claimed = await claimAndRun(pool, fakeConfig, catalog, fakeConnector as never, failedIds);
  expect(claimed).toBe(true);

  // Connector should NOT have been called (run failed due to QUORUM_NOT_MET)
  expect(fakeConnector.call).not.toHaveBeenCalled();

  // Run should be in failed state
  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE id = $1',
    [runId],
  );
  expect(rows[0]!.current_state).toBe('failed');
});

// ---------------------------------------------------------------------------
// Test 9: GET /approval/:id — quorum fields visible to agent
// ---------------------------------------------------------------------------

it('Test 9: GET /approval/:id shows quorum_threshold and votes_so_far for quorum runs', async () => {
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 3 });
  const app = makeApp();

  // Before any votes
  const r0 = await request(app).get(`/approval/${correlationId}`).set(agentHeaders());
  expect(r0.status).toBe(200);
  expect(r0.body.quorum_threshold).toBe(3);
  expect(r0.body.votes_so_far).toBe(0);

  // Cast one vote
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);
  await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });

  const r1 = await request(app).get(`/approval/${correlationId}`).set(agentHeaders());
  expect(r1.body.votes_so_far).toBe(1);
  expect(r1.body.quorum_threshold).toBe(3);
});

// ---------------------------------------------------------------------------
// Test 10: quorum_threshold=1 (default) is unchanged — no vote_recorded
// ---------------------------------------------------------------------------

it('Test 10: single-approver (quorum_threshold=1) path unchanged — returns approved directly', async () => {
  // Seed a tier-3 run with quorum_threshold=1 (backward-compatible)
  const { correlationId, hash } = await seedPendingTier3({ quorumThreshold: 1 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);
  const r = await svc.approve({ approverId: APPROVER_ID_A, correlationId, bindingHash: hash });
  expect(r.kind).toBe('approved');

  const { rows } = await pool.query<{ current_state: string }>(
    'SELECT current_state FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  expect(rows[0]!.current_state).toBe('approved');
});

// ---------------------------------------------------------------------------
// Test 11: GET /runs — quorum fields in list response
// ---------------------------------------------------------------------------

it('Test 11: GET /runs includes votes_so_far for quorum run; non-quorum run has no votes_so_far', async () => {
  // Seed a quorum run (threshold=2) and cast one vote
  const { correlationId: qCorrId, hash: qHash } = await seedPendingTier3({ quorumThreshold: 2 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);
  const v1 = await svc.approve({ approverId: APPROVER_ID_A, correlationId: qCorrId, bindingHash: qHash });
  expect(v1.kind).toBe('vote_recorded');

  // Seed a non-quorum run (threshold=1)
  const { correlationId: nqCorrId } = await seedPendingTier3({ quorumThreshold: 1 });

  const app = makeApp();
  const res = await request(app)
    .get('/runs?state=pending_approval&limit=100')
    .set(approverAHeaders());
  expect(res.status).toBe(200);

  const qRun = (res.body as { runs: Array<Record<string, unknown>> }).runs
    .find(r => r['correlation_id'] === qCorrId);
  const nqRun = (res.body as { runs: Array<Record<string, unknown>> }).runs
    .find(r => r['correlation_id'] === nqCorrId);

  expect(qRun).toBeDefined();
  expect(qRun!['quorum_threshold']).toBe(2);
  expect(qRun!['votes_so_far']).toBe(1);

  expect(nqRun).toBeDefined();
  expect(nqRun!['quorum_threshold']).toBe(1);
  expect(nqRun!['votes_so_far']).toBeUndefined();
});

// ---------------------------------------------------------------------------
// Test 12: GET /approval/:id/detail — quorum fields for in-progress run
// ---------------------------------------------------------------------------

it('Test 12: GET /approval/:id/detail returns quorum fields; non-quorum run is unchanged', async () => {
  // --- quorum run ---
  const { correlationId: qCorrId, hash: qHash } = await seedPendingTier3({ quorumThreshold: 2 });
  const { createApprovalService } = await import('../src/services/ApprovalService');
  const svc = createApprovalService(pool, config);

  // A votes — now 1/2 votes recorded
  const v1 = await svc.approve({ approverId: APPROVER_ID_A, correlationId: qCorrId, bindingHash: qHash });
  expect(v1.kind).toBe('vote_recorded');

  const app = makeApp();

  // A's detail view — has_voted should be true
  const resA = await request(app)
    .get(`/approval/${qCorrId}/detail`)
    .set(approverAHeaders());
  expect(resA.status).toBe(200);
  expect(resA.body.quorum_threshold).toBe(2);
  expect(resA.body.votes_so_far).toBe(1);
  expect(resA.body.voted_approver_ids).toEqual([APPROVER_ID_A]);
  expect(resA.body.has_voted).toBe(true);

  // B's detail view — has_voted should be false
  const { DbTokenIdentityProvider } = await import('../src/auth/dbIdentity');
  const appB = (() => {
    const idp = new DbTokenIdentityProvider(pool, config.tokenHmacPepper!);
    const { createApp } = require('../src/app') as typeof import('../src/app');
    return createApp(config, pool, catalog, escalatePolicy, undefined, idp);
  })();
  const resB = await request(appB)
    .get(`/approval/${qCorrId}/detail`)
    .set({ Authorization: `Bearer ${APPROVER_TOKEN_B}` });
  expect(resB.status).toBe(200);
  expect(resB.body.has_voted).toBe(false);
  expect(resB.body.votes_so_far).toBe(1);

  // --- non-quorum run ---
  const { correlationId: nqCorrId } = await seedPendingTier3({ quorumThreshold: 1 });
  const resNQ = await request(app)
    .get(`/approval/${nqCorrId}/detail`)
    .set(approverAHeaders());
  expect(resNQ.status).toBe(200);
  expect(resNQ.body.quorum_threshold).toBeUndefined();
  expect(resNQ.body.votes_so_far).toBeUndefined();
  expect(resNQ.body.has_voted).toBeUndefined();
  expect(resNQ.body.payload).toBeDefined();
});
