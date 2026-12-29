/**
 * Integration tests for the verify-evidence CLI (runVerifyEvidence function + compiled binary).
 *
 * Tamper-matrix tests use programmatically constructed bundles — no DB needed.
 * "Real bundle" tests use supertest + DB to export and verify an actual bundle.
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import { generateKeyPairSync, createPublicKey } from 'node:crypto';
import { writeFileSync, mkdtempSync, existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig, makeKeyRing } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { randomUUID } from 'node:crypto';
import { signReceipt } from '../src/receipt/signer';
import type { ReceiptKeyPair } from '../src/receipt/signer';
import type { ApprovalReceipt } from '../src/receipt/types';
import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { signBundle } from '../src/services/EvidenceService';
import type { EvidenceBundle } from '../src/services/EvidenceService';
import { testDatabaseUrl } from './helpers/testDb';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DIST_CLI = join(__dirname, '../dist/cli/verify-evidence.js');
const GATEWAY_DIR = join(__dirname, '..');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const DB_URL         = testDatabaseUrl();
const AGENT_TOKEN    = 'agent-token-verevid-32-chars-min';
const APPROVER_TOKEN = 'approver-token-verevid-32chars!!';
const AGENT_ID       = 'agent-verevid-001';
const APPROVER_ID    = 'approver-verevid-001';
const ENC_KEY_HEX    = 'd'.repeat(64);
const AUDIT_KEY      = 'verevid-audit-key-that-is-32ch!!';
const SEED_TOOL      = 'test_write';
const SEED_PAYLOAD   = { seeded: true } as const;

function generateTestPair(): ReceiptKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
  });
  return {
    privateKey: Buffer.from(privateKey as unknown as ArrayBuffer),
    publicKey:  Buffer.from(publicKey  as unknown as ArrayBuffer),
  };
}

function generateReceiptKeyEnv(pair: ReceiptKeyPair): string {
  return `rk1:${pair.privateKey.toString('base64url')}`;
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
let pool: Pool | undefined;
let config: GatewayConfig;
let catalog: ToolCatalog;
const testPair   = generateTestPair();
const testKeyRing = makeKeyRing(testPair, 'rk1');
const pubPem = createPublicKey({ key: testPair.publicKey, format: 'der', type: 'spki' })
  .export({ type: 'spki', format: 'pem' }) as string;

let tmpDir: string;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }
function uniqueKey()       { return `vevkey-${Date.now()}-${Math.random().toString(36).slice(2)}`; }

const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

function makeApp() { return createApp(config, pool!, catalog, escalatePolicy); }

// ---------------------------------------------------------------------------
// Bundle construction helpers (no DB)
// ---------------------------------------------------------------------------

function makeReceiptObj(opts: Partial<ApprovalReceipt> = {}): ApprovalReceipt {
  return {
    v: 1,
    correlation_id: opts.correlation_id ?? 'test-corr-id',
    tool_name:       opts.tool_name       ?? SEED_TOOL,
    catalog_version: opts.catalog_version ?? null,
    binding_hash:    opts.binding_hash    ?? 'a'.repeat(64),
    decision:        opts.decision        ?? 'approved',
    approver_id:     opts.approver_id     ?? APPROVER_ID,
    decided_at:      opts.decided_at      ?? '2026-01-01T00:00:00.000Z',
    ttl_expires_at:  opts.ttl_expires_at  ?? null,
    audit_seq_no:    opts.audit_seq_no    ?? 1,
    audit_event_hash: opts.audit_event_hash ?? 'b'.repeat(64),
    hash_version:    opts.hash_version    ?? 1,
    key_id:          opts.key_id          ?? 'rk1',
  };
}

function makeAuditEvents(count: number, startSeq = 1): EvidenceBundle['runs'][number]['audit_events'] {
  const events: EvidenceBundle['runs'][number]['audit_events'] = [];
  let prevHash = '0'.repeat(64);
  for (let i = 0; i < count; i++) {
    const seqNo = startSeq + i;
    const hash = `${seqNo.toString().padStart(2, '0')}${'c'.repeat(62)}`;
    events.push({
      seq_no:          seqNo,
      event_type:      'proposed',
      actor_id:        AGENT_ID,
      tool_name:       SEED_TOOL,
      payload_hash:    'a'.repeat(64),
      meta:            null,
      prev_event_hash: prevHash,
      event_hash:      hash,
      created_at:      '2026-01-01T00:00:00.000Z',
      hash_version:    1,
    });
    prevHash = hash;
  }
  return events;
}

function makeValidBundle(opts: {
  correlationId?: string;
  toolName?: string;
  withReceipt?: boolean;
  auditEventCount?: number;
  bundleKind?: 'single_run' | 'agent_range';
  currentState?: string;
}): EvidenceBundle {
  const correlationId = opts.correlationId ?? 'test-corr-id';
  const toolName      = opts.toolName      ?? SEED_TOOL;
  const events        = makeAuditEvents(opts.auditEventCount ?? 2);

  let storedReceipt: EvidenceBundle['runs'][number]['receipt'] = null;
  if (opts.withReceipt !== false) {
    const receipt = makeReceiptObj({ correlation_id: correlationId, tool_name: toolName });
    storedReceipt = signReceipt(receipt, testKeyRing);
  }

  const spkiPem = createPublicKey({ key: testPair.publicKey, format: 'der', type: 'spki' })
    .export({ type: 'spki', format: 'pem' }) as string;

  return {
    v: 1,
    bundle_kind: opts.bundleKind ?? 'single_run',
    exported_at: '2026-01-01T00:00:00.000Z',
    key_id: null,       // unsigned — bundle sig check is skipped for null
    runs: [{
      correlation_id:  correlationId,
      tool_name:       toolName,
      action_class:    'write',
      actor_id:        AGENT_ID,
      catalog_version: null,
      risk_tier:       2,
      current_state:   opts.currentState ?? 'executed',
      payload_hash:    'a'.repeat(64),
      ttl_expires_at:  null,
      approved_by:     APPROVER_ID,
      execution_result: null,
      receipt:         storedReceipt,
      audit_events:    events,
      run_seq_nos:     events.map(e => e.seq_no),
    }],
    embedded_keys: [{ key_id: 'rk1', spki_pem: spkiPem }],
    signature: null,    // unsigned
  };
}

/** Produces a bundle signed with testKeyRing — bundle sig check will run for these. */
function makeSignedBundle(opts: Parameters<typeof makeValidBundle>[0]): EvidenceBundle {
  const bundle = makeValidBundle(opts);
  bundle.key_id = testKeyRing.activeKeyId;
  bundle.signature = signBundle(
    { v: bundle.v, bundle_kind: bundle.bundle_kind, exported_at: bundle.exported_at,
      key_id: bundle.key_id, runs: bundle.runs, embedded_keys: bundle.embedded_keys },
    testKeyRing,
  );
  return bundle;
}

function writeBundleFile(bundle: unknown): string {
  const f = join(tmpDir, `bundle-${randomUUID()}.json`);
  writeFileSync(f, JSON.stringify(bundle));
  return f;
}

function writePubKeyFile(pem: string): string {
  const f = join(tmpDir, 'pubkey.pem');
  writeFileSync(f, `# key_id: rk1\n${pem}`);
  return f;
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------
beforeAll(async () => {
  tmpDir = mkdtempSync(join(tmpdir(), 'verify-evidence-test-'));

  if (!existsSync(DIST_CLI)) {
    spawnSync('npm', ['run', 'build'], { cwd: GATEWAY_DIR, stdio: 'inherit' });
  }
  if (!existsSync(DIST_CLI)) {
    throw new Error(
      'dist/cli/verify-evidence.js not found — run npm run build before running integration tests',
    );
  }

  process.env.DATABASE_URL              = DB_URL;
  process.env.AGENT_ID                  = AGENT_ID;
  process.env.AGENT_TOKEN               = AGENT_TOKEN;
  process.env.APPROVER_ID               = APPROVER_ID;
  process.env.APPROVER_TOKEN            = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS           = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID  = 'k1';
  process.env.PAYLOAD_KEYS              = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID     = 'k1';
  process.env.REDACTION_HMAC_KEY        = 'verevid-redaction-key-32-chars!!';
  process.env.RECEIPT_SIGNING_KEYS          = generateReceiptKeyEnv(testPair);
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';

  config = loadConfig();
  pool   = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool?.end(); });

// ---------------------------------------------------------------------------
// Helper: seed a pending_approval run, then approve it
// ---------------------------------------------------------------------------
async function createApprovedRun(): Promise<{ correlationId: string }> {
  const catalogVersion = null;
  const idemKey        = uniqueKey();
  const ttlAt          = new Date(Date.now() + 5 * 60 * 1000);
  const aad            = makeAad(AGENT_ID, idemKey, SEED_TOOL, catalogVersion);
  const hash           = bindingHash(SEED_TOOL, catalogVersion, SEED_PAYLOAD);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, JSON.stringify(SEED_PAYLOAD), aad);

  const { rows } = await pool!.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'pending_approval', 2, $8, $9)
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), SEED_TOOL, AGENT_ID, hash, encrypted, payloadKeyId, ttlAt, catalogVersion],
  );
  const { correlation_id: correlationId } = rows[0]!;

  const approveRes = await request(makeApp())
    .post(`/approval/${correlationId}/approve`)
    .set(approverHeaders())
    .send({ binding_hash: hash });
  expect(approveRes.status).toBe(200);

  // Wait for async receipt write before advancing state
  await new Promise(r => setTimeout(r, 150));

  // approved is not terminal; walk through legal transitions: approved -> executing -> executed
  await pool!.query(
    `UPDATE action_runs SET current_state = 'executing', execution_claimed_at = now() WHERE correlation_id = $1`,
    [correlationId],
  );
  await pool!.query(
    `UPDATE action_runs SET current_state = 'executed', execution_result = '{}' WHERE correlation_id = $1`,
    [correlationId],
  );

  return { correlationId };
}

// ---------------------------------------------------------------------------
// Tamper matrix: runVerifyEvidence (library function, no DB needed)
// ---------------------------------------------------------------------------

describe('runVerifyEvidence — tamper matrix', () => {
  // makeValidBundle builds unsigned bundles so the per-run checks (chain links,
  // receipts) are reached on their own; those tests pass allowUnsigned. An
  // unsigned bundle without it fails with BUNDLE_UNSIGNED (see below).
  let keyFile: string;

  beforeAll(() => {
    keyFile = writePubKeyFile(pubPem);
  });

  it('1. valid single-run bundle with key file → exit 0', () => {
    const bundle = makeValidBundle({});
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(0);
    const out = JSON.parse(result.output) as { ok: boolean; runs: number };
    expect(out.ok).toBe(true);
    expect(out.runs).toBe(1);
  });

  it('2. valid agent-range bundle (2 runs) → exit 0', () => {
    const bundle = makeValidBundle({ bundleKind: 'agent_range' });
    const corr2 = 'test-corr-id-2';
    const events2 = makeAuditEvents(1, 10);
    const receipt2 = makeReceiptObj({ correlation_id: corr2 });
    const stored2 = signReceipt(receipt2, testKeyRing);
    bundle.runs.push({
      ...bundle.runs[0]!,
      correlation_id: corr2,
      receipt: stored2,
      audit_events: events2,
      run_seq_nos: events2.map(e => e.seq_no),
    });
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(0);
    const out = JSON.parse(result.output) as { ok: boolean; runs: number };
    expect(out.ok).toBe(true);
    expect(out.runs).toBe(2);
  });

  it('3. receipt signature tampered → exit 1, SIG_INVALID', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.receipt!.signature = 'Z'.repeat(88);
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('SIG_INVALID');
  });

  it('4. receipt key_id changed to unknown → exit 1, SIG_KEY_NOT_FOUND', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.receipt!.receipt = { ...bundle.runs[0]!.receipt!.receipt, key_id: 'unknown-key' };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('SIG_KEY_NOT_FOUND');
  });

  it('5. no --key-file, no --trust-embedded-keys → exit 1, NO_TRUSTED_KEY', () => {
    const bundle = makeValidBundle({});
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('NO_TRUSTED_KEY');
  });

  it('6. receipt.correlation_id changed → exit 1, RECEIPT_MISMATCH_CORRELATION_ID', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.receipt!.receipt = { ...bundle.runs[0]!.receipt!.receipt, correlation_id: 'wrong-id' };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('RECEIPT_MISMATCH_CORRELATION_ID');
  });

  it('7. receipt.tool_name changed → exit 1, RECEIPT_MISMATCH_TOOL_NAME', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.receipt!.receipt = { ...bundle.runs[0]!.receipt!.receipt, tool_name: 'other_tool' };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('RECEIPT_MISMATCH_TOOL_NAME');
  });

  it('8. receipt.catalog_version changed → exit 1, RECEIPT_MISMATCH_CATALOG_VERSION', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.receipt!.receipt = { ...bundle.runs[0]!.receipt!.receipt, catalog_version: 'v2' };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('RECEIPT_MISMATCH_CATALOG_VERSION');
  });

  it('9. audit event_hash overwritten → exit 1, CHAIN_BREAK', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.audit_events[0]!.event_hash = 'e'.repeat(64);
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('CHAIN_BREAK');
  });

  it('10. audit seq_no gap → exit 1, CHAIN_GAP', () => {
    const bundle = makeValidBundle({ auditEventCount: 3 });
    bundle.runs[0]!.audit_events[1]!.seq_no = 99;
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('CHAIN_GAP');
  });

  it('11. bundle with receipt null, clean chain → exit 0', () => {
    const bundle = makeValidBundle({ withReceipt: false });
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(0);
  });

  it('12. bundle with receipt null, chain break → exit 1, CHAIN_BREAK', () => {
    const bundle = makeValidBundle({ withReceipt: false });
    bundle.runs[0]!.audit_events[0]!.event_hash = 'f'.repeat(64);
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('CHAIN_BREAK');
  });

  it('13. bundle.v: 2 → exit 1, BUNDLE_VERSION', () => {
    const bundle = { ...makeValidBundle({}), v: 2 };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('BUNDLE_VERSION');
  });

  it('14. bundle missing runs field → exit 1, BUNDLE_SCHEMA', () => {
    const bundle = { v: 1, bundle_kind: 'single_run', exported_at: '2026-01-01T00:00:00.000Z', embedded_keys: [] };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('BUNDLE_SCHEMA');
  });

  it('15. --trust-embedded-keys with embedded key → exit 0, warning on stderr', () => {
    const bundle = makeValidBundle({});
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: true, allowUnsigned: true });
    expect(result.exitCode).toBe(0);
    expect(result.warnings.some(w => w.includes('WARNING'))).toBe(true);
  });

  it('16. --key-file with wrong key → exit 1, SIG_INVALID', () => {
    const bundle = makeValidBundle({});
    const { publicKey: wrongPub } = generateTestPair();
    const wrongPem = createPublicKey({ key: wrongPub, format: 'der', type: 'spki' })
      .export({ type: 'spki', format: 'pem' }) as string;
    // Write a key file with the right key_id but a different key
    const wrongKeyFile = join(tmpDir, `wrong-key-${randomUUID()}.pem`);
    writeFileSync(wrongKeyFile, `# key_id: rk1\n${wrongPem}`);
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: wrongKeyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('SIG_INVALID');
  });

  it('17. no receipt + --trust-embedded-keys → exit 0 (no sig check)', () => {
    const bundle = makeValidBundle({ withReceipt: false });
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: true, allowUnsigned: true });
    expect(result.exitCode).toBe(0);
  });

  // ---------------------------------------------------------------------------
  // Bundle-level signature tests (new: previously-unprotected fields)
  // These use makeSignedBundle() — bundle.signature is non-null, so the
  // bundle-level check runs before any per-run checks.
  // ---------------------------------------------------------------------------

  it('18. signed bundle, tamper action_class → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.action_class = 'read'; // was 'write'
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('19. signed bundle, tamper actor_id → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.actor_id = 'different-actor';
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('20. signed bundle, tamper risk_tier → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.risk_tier = 1; // was 2
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('21. signed bundle, tamper current_state → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.current_state = 'approved'; // was 'executed'
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('22. signed bundle, tamper execution_result → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.execution_result = { injected: true };
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('23. signed bundle, tamper approved_by → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.approved_by = 'different-approver';
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('24. signed bundle, tamper run-level payload_hash → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({});
    bundle.runs[0]!.payload_hash = 'b'.repeat(64); // was 'a'.repeat(64)
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('25. signed blocked run (receipt: null), tamper current_state → exit 1, BUNDLE_SIG_INVALID', () => {
    const bundle = makeSignedBundle({ withReceipt: false, currentState: 'blocked' });
    expect(bundle.runs[0]!.receipt).toBeNull();
    bundle.runs[0]!.current_state = 'executed'; // tamper the terminal state
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });

  it('26. signed bundle, no --key-file, no --trust-embedded-keys → exit 1, NO_TRUSTED_KEY (fires at bundle level)', () => {
    // receipt: null — no per-run receipt check, but bundle sig check still fires
    const bundle = makeSignedBundle({ withReceipt: false });
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    expect(out.reason).toBe('NO_TRUSTED_KEY');
  });

  it('27. signed bundle + --trust-embedded-keys → exit 0, warning on stderr', () => {
    const bundle = makeSignedBundle({});
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile: null, trustEmbedded: true });
    expect(result.exitCode).toBe(0);
    expect(result.warnings.some(w => w.includes('WARNING'))).toBe(true);
  });

  it('28. unsigned bundle, run.payload_hash tampered to mismatch receipt.binding_hash → exit 1, RECEIPT_MISMATCH_PAYLOAD_HASH', () => {
    // payload_hash and binding_hash both default to 'a'.repeat(64); tamper run.payload_hash only.
    // The receipt remains validly signed, so SIG_INVALID is not reached; the cross-check fires first.
    const bundle = makeValidBundle({});
    bundle.runs[0]!.payload_hash = 'z'.repeat(64);
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('RECEIPT_MISMATCH_PAYLOAD_HASH');
  });
});

// ---------------------------------------------------------------------------
// Real bundle from endpoint + verify
// ---------------------------------------------------------------------------

describe('runVerifyEvidence — real export from endpoint', () => {
  let keyFile: string;

  beforeAll(() => {
    keyFile = writePubKeyFile(pubPem);
  });

  it('export approved run via endpoint, verify with key file → exit 0', async () => {
    const { correlationId } = await createApprovedRun();

    const exportRes = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(exportRes.status).toBe(200);

    const bundleFile = writeBundleFile(exportRes.body);
    const result = runVerifyEvidence({ bundleFile, keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(0);
    const out = JSON.parse(result.output) as { ok: boolean; runs: number };
    expect(out.ok).toBe(true);
    expect(out.runs).toBe(1);
  });

  it('tamper any field in real signed bundle → exit 1, BUNDLE_SIG_INVALID', async () => {
    const { correlationId } = await createApprovedRun();

    const exportRes = await request(makeApp())
      .get(`/actions/${correlationId}/evidence`)
      .set(approverHeaders());
    expect(exportRes.status).toBe(200);

    const bundle = exportRes.body as EvidenceBundle;
    // Tamper the per-run receipt signature — the bundle-level sig catches it first
    if (bundle.runs[0]?.receipt) {
      bundle.runs[0].receipt.signature = 'A'.repeat(88);
    }

    const bundleFile = writeBundleFile(bundle);
    const result = runVerifyEvidence({ bundleFile, keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; reason: string };
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });
});

// ---------------------------------------------------------------------------
// Interleaved concurrent runs: verifier must not false-fail with CHAIN_GAP
// ---------------------------------------------------------------------------

describe('runVerifyEvidence — concurrent interleaved runs', () => {
  let keyFile: string;

  beforeAll(() => {
    keyFile = writePubKeyFile(pubPem);
  });

  it('run A events interleaved with run B → verify exits 0 (no false CHAIN_GAP)', async () => {
    const hash = bindingHash(SEED_TOOL, null, SEED_PAYLOAD);

    // Run A: creates proposed + escalated events (seq N, N+1)
    const aRes = await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: SEED_TOOL, payload: SEED_PAYLOAD });
    expect(aRes.status).toBe(202);
    const corrA = aRes.body.correlation_id as string;

    // Run B: creates proposed + escalated events (seq N+2, N+3) — interleaved with A
    const bRes = await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: SEED_TOOL, payload: SEED_PAYLOAD });
    expect(bRes.status).toBe(202);

    // Approve run A, creating its second audit event (seq N+4, 'approved') — gaps exist
    const approveRes = await request(makeApp())
      .post(`/approval/${corrA}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(approveRes.status).toBe(200);

    // Walk run A to executed (SQL update — no audit events written here)
    await new Promise(r => setTimeout(r, 150));
    await pool!.query(
      `UPDATE action_runs SET current_state = 'executing', execution_claimed_at = now() WHERE correlation_id = $1`,
      [corrA],
    );
    await pool!.query(
      `UPDATE action_runs SET current_state = 'executed', execution_result = '{}' WHERE correlation_id = $1`,
      [corrA],
    );

    // Export run A's evidence — it's now terminal
    const evidRes = await request(makeApp())
      .get(`/actions/${corrA}/evidence`)
      .set(approverHeaders());
    expect(evidRes.status).toBe(200);

    const bundle = evidRes.body as EvidenceBundle;
    const runA = bundle.runs[0]!;

    // Window should contain run B's interleaved events (more events than run A's own)
    expect(runA.audit_events.length).toBeGreaterThan(runA.run_seq_nos.length);
    // run A owns 3 events (proposed, escalated, approved) with gaps in between
    expect(runA.run_seq_nos.length).toBe(3);

    // Verify should pass — no false CHAIN_GAP from B's interleaved events
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(0);
    const out = JSON.parse(result.output) as { ok: boolean; runs: number };
    expect(out.ok).toBe(true);
    expect(out.runs).toBe(1);
  });

  it('tamper a foreign event in the window → exit 1, BUNDLE_SIG_INVALID', async () => {
    // A signed bundle means any tamper in the window triggers BUNDLE_SIG_INVALID before CHAIN_BREAK
    const hash = bindingHash(SEED_TOOL, null, SEED_PAYLOAD);

    const aRes = await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: SEED_TOOL, payload: SEED_PAYLOAD });
    expect(aRes.status).toBe(202);
    const corrA2 = aRes.body.correlation_id as string;

    await request(makeApp())
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: SEED_TOOL, payload: SEED_PAYLOAD });

    const approveRes = await request(makeApp())
      .post(`/approval/${corrA2}/approve`)
      .set(approverHeaders())
      .send({ binding_hash: hash });
    expect(approveRes.status).toBe(200);

    await new Promise(r => setTimeout(r, 150));
    await pool!.query(
      `UPDATE action_runs SET current_state = 'executing', execution_claimed_at = now() WHERE correlation_id = $1`,
      [corrA2],
    );
    await pool!.query(
      `UPDATE action_runs SET current_state = 'executed', execution_result = '{}' WHERE correlation_id = $1`,
      [corrA2],
    );

    const evidRes = await request(makeApp())
      .get(`/actions/${corrA2}/evidence`)
      .set(approverHeaders());
    expect(evidRes.status).toBe(200);

    const bundle = evidRes.body as EvidenceBundle;
    // Tamper a foreign event's event_hash in the window
    const foreignIdx = bundle.runs[0]!.audit_events.findIndex(
      e => !bundle.runs[0]!.run_seq_nos.includes(e.seq_no),
    );
    if (foreignIdx >= 0) {
      bundle.runs[0]!.audit_events[foreignIdx]!.event_hash = 'F'.repeat(64);
    }

    const result = runVerifyEvidence({ bundleFile: writeBundleFile(bundle), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { reason: string };
    // Signed bundle → bundle-level sig catches the tamper first
    expect(out.reason).toBe('BUNDLE_SIG_INVALID');
  });
});

// ---------------------------------------------------------------------------
// Unsigned bundles: fail unless --allow-unsigned
// ---------------------------------------------------------------------------

describe('runVerifyEvidence — unsigned bundles', () => {
  let keyFile: string;
  beforeAll(() => { keyFile = writePubKeyFile(pubPem); });

  /** A signed bundle with "signature" deleted (or nulled): nothing in it can be trusted. */
  function stripped(how: 'delete' | 'null'): EvidenceBundle {
    const bundle = makeSignedBundle({}) as Partial<EvidenceBundle>;
    if (how === 'delete') delete bundle.signature; else bundle.signature = null;
    return bundle as EvidenceBundle;
  }

  it.each(['delete', 'null'] as const)('signature removed (%s), even with --key-file → exit 1, BUNDLE_UNSIGNED', (how) => {
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(stripped(how)), keyFile, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    expect(JSON.parse(result.output)).toMatchObject({ ok: false, reason: 'BUNDLE_UNSIGNED' });
  });

  it('signature removed, with --trust-embedded-keys or no key at all → BUNDLE_UNSIGNED', () => {
    for (const opts of [{ keyFile: null, trustEmbedded: true }, { keyFile: null, trustEmbedded: false }]) {
      const result = runVerifyEvidence({ bundleFile: writeBundleFile(stripped('delete')), ...opts });
      expect(result.exitCode).toBe(1);
      expect(JSON.parse(result.output)).toMatchObject({ ok: false, reason: 'BUNDLE_UNSIGNED' });
    }
  });

  it('a bundle exported unsigned (key_id null) → BUNDLE_UNSIGNED', () => {
    const result = runVerifyEvidence({ bundleFile: writeBundleFile(makeValidBundle({ withReceipt: false })), keyFile: null, trustEmbedded: false });
    expect(result.exitCode).toBe(1);
    expect(JSON.parse(result.output)).toMatchObject({ ok: false, reason: 'BUNDLE_UNSIGNED' });
  });

  it('--allow-unsigned → exit 0 with "signed": false and a warning; the other checks still run', () => {
    const ok = runVerifyEvidence({ bundleFile: writeBundleFile(stripped('delete')), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(ok.exitCode).toBe(0);
    expect(JSON.parse(ok.output)).toEqual({ ok: true, signed: false, runs: 1, bundle_kind: 'single_run', repaired_receipts: [] });
    expect(ok.warnings.join('\n')).toMatch(/WARNING: --allow-unsigned.*no signature/s);

    const broken = makeValidBundle({});
    broken.runs[0]!.audit_events[1]!.prev_event_hash = 'f'.repeat(64);
    const bad = runVerifyEvidence({ bundleFile: writeBundleFile(broken), keyFile, trustEmbedded: false, allowUnsigned: true });
    expect(bad.exitCode).toBe(1);
    expect(JSON.parse(bad.output)).toMatchObject({ reason: 'CHAIN_BREAK' });
  });

  it('a signed bundle reports "signed": true, and --allow-unsigned changes nothing for it', () => {
    for (const allowUnsigned of [false, true]) {
      const result = runVerifyEvidence({ bundleFile: writeBundleFile(makeSignedBundle({})), keyFile, trustEmbedded: false, allowUnsigned });
      expect(result.exitCode).toBe(0);
      expect(JSON.parse(result.output)).toEqual({ ok: true, signed: true, runs: 1, bundle_kind: 'single_run', repaired_receipts: [] });
      expect(result.warnings).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------
// Compiled CLI binary e2e (spawnSync)
// ---------------------------------------------------------------------------

describe('verify-evidence compiled CLI e2e', () => {
  let keyFile: string;

  beforeAll(() => {
    keyFile = writePubKeyFile(pubPem);
  });

  it('spawns CLI and exits 0 on a valid bundle with --key-file', () => {
    const bundle = makeValidBundle({ withReceipt: false }); // no receipt = no key needed for chain check
    const bundleFile = writeBundleFile(bundle);
    const result = spawnSync('node', [DIST_CLI, bundleFile, '--allow-unsigned'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(result.status).toBe(0);
    const out = JSON.parse(result.stdout) as { ok: boolean };
    expect(out.ok).toBe(true);
  });

  it('spawns CLI with receipt and --key-file → exits 0', () => {
    const bundle = makeValidBundle({});
    const bundleFile = writeBundleFile(bundle);
    const result = spawnSync('node', [DIST_CLI, bundleFile, '--allow-unsigned', '--key-file', keyFile], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(result.status).toBe(0);
    const out = JSON.parse(result.stdout) as { ok: boolean };
    expect(out.ok).toBe(true);
  });

  it('spawns CLI with tampered sig → exits 1', () => {
    const bundle = makeValidBundle({});
    bundle.runs[0]!.receipt!.signature = 'B'.repeat(88);
    const bundleFile = writeBundleFile(bundle);
    const result = spawnSync('node', [DIST_CLI, bundleFile, '--allow-unsigned', '--key-file', keyFile], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(result.status).toBe(1);
    const out = JSON.parse(result.stdout) as { ok: boolean; reason: string };
    expect(out.reason).toBe('SIG_INVALID');
  });

  it('spawns CLI on an unsigned bundle → exits 1, BUNDLE_UNSIGNED; with --allow-unsigned → exits 0 with a warning', () => {
    const bundleFile = writeBundleFile(makeValidBundle({ withReceipt: false }));
    const refused = spawnSync('node', [DIST_CLI, bundleFile, '--key-file', keyFile], { encoding: 'utf8', timeout: 10_000 });
    expect(refused.status).toBe(1);
    expect(JSON.parse(refused.stdout)).toMatchObject({ ok: false, reason: 'BUNDLE_UNSIGNED' });

    const allowed = spawnSync('node', [DIST_CLI, bundleFile, '--allow-unsigned'], { encoding: 'utf8', timeout: 10_000 });
    expect(allowed.status).toBe(0);
    expect(JSON.parse(allowed.stdout)).toMatchObject({ ok: true, signed: false });
    expect(allowed.stderr).toContain('WARNING: --allow-unsigned');
  });

  it('usage text names --allow-unsigned and BUNDLE_UNSIGNED', () => {
    const result = spawnSync('node', [DIST_CLI], { encoding: 'utf8', timeout: 5_000 });
    expect(result.stderr).toContain('--allow-unsigned');
    expect(result.stderr).toContain('BUNDLE_UNSIGNED');
  });

  it('spawns CLI with no args → exits 2', () => {
    const result = spawnSync('node', [DIST_CLI], {
      encoding: 'utf8',
      timeout: 5_000,
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Usage:');
  });

  it('spawns CLI with --trust-embedded-keys → exits 0, warning on stderr', () => {
    const bundle = makeValidBundle({ withReceipt: false });
    const bundleFile = writeBundleFile(bundle);
    const result = spawnSync('node', [DIST_CLI, bundleFile, '--allow-unsigned', '--trust-embedded-keys'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(result.status).toBe(0);
  });
});
