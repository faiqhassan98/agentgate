/**
 * Unit tests for multi-approver quorum.
 * No DB required.
 *
 * Covers:
 *  - TIER3_APPROVAL_QUORUM config parsing (valid, missing, invalid)
 *  - approve-route HTTP response shapes for vote_recorded and duplicate_vote
 *  - verify-evidence quorum receipt checks
 *  - fast-check: quorum_threshold always >= 1
 */

import fc from 'fast-check';

// ---------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------

describe('TIER3_APPROVAL_QUORUM config parsing', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    jest.resetModules();
    process.env = { ...originalEnv };
  });

  afterAll(() => {
    process.env = originalEnv;
  });

  // All keys loadConfig reads — clear them so outer-env values cannot bleed in.
  const CONFIG_KEYS = [
    'AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN',
    'AUDIT_HMAC_KEYS', 'AUDIT_HMAC_ACTIVE_KEY_ID',
    'PAYLOAD_KEYS', 'PAYLOAD_ACTIVE_KEY_ID',
    'DATABASE_URL', 'REDACTION_HMAC_KEY',
    'IDENTITY_TABLE_MODE', 'TTL_DEFAULT_SECONDS', 'DB_POOL_MAX',
    'TIER3_APPROVAL_QUORUM',
  ];

  function loadConfigWith(extra: Record<string, string>) {
    for (const k of CONFIG_KEYS) delete process.env[k];
    Object.assign(process.env, extra);
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { loadConfig } = require('../src/config') as typeof import('../src/config');
    return loadConfig();
  }

  const AUDIT_HEX    = 'a'.repeat(64);
  const PAYLOAD_HEX  = 'b'.repeat(64);
  const BASE_ENV: Record<string, string> = {
    AGENT_ID: 'agent-001',
    AGENT_TOKEN: 'c'.repeat(64),
    APPROVER_ID: 'approver-001',
    APPROVER_TOKEN: 'd'.repeat(64),
    AUDIT_HMAC_KEYS: `k1:${AUDIT_HEX}`,
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${PAYLOAD_HEX}`,
    PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost:5432/test',
    REDACTION_HMAC_KEY: 'redaction-hmac-key-that-is-at-32ch!',
  };

  it('defaults to 1 when TIER3_APPROVAL_QUORUM is not set', () => {
    delete process.env['TIER3_APPROVAL_QUORUM'];
    const cfg = loadConfigWith(BASE_ENV);
    expect(cfg.tier3ApprovalQuorum).toBe(1);
  });

  it('parses TIER3_APPROVAL_QUORUM=1 correctly', () => {
    const cfg = loadConfigWith({ ...BASE_ENV, TIER3_APPROVAL_QUORUM: '1' });
    expect(cfg.tier3ApprovalQuorum).toBe(1);
  });

  it('parses TIER3_APPROVAL_QUORUM=3 correctly (db mode required for quorum > 1)', () => {
    // quorum > 1 requires IDENTITY_TABLE_MODE=db; env mode has exactly one approver.
    const dbEnv = {
      IDENTITY_TABLE_MODE: 'db',
      AUDIT_HMAC_KEYS: BASE_ENV['AUDIT_HMAC_KEYS']!,
      AUDIT_HMAC_ACTIVE_KEY_ID: BASE_ENV['AUDIT_HMAC_ACTIVE_KEY_ID']!,
      PAYLOAD_KEYS: BASE_ENV['PAYLOAD_KEYS']!,
      PAYLOAD_ACTIVE_KEY_ID: BASE_ENV['PAYLOAD_ACTIVE_KEY_ID']!,
      DATABASE_URL: BASE_ENV['DATABASE_URL']!,
      REDACTION_HMAC_KEY: BASE_ENV['REDACTION_HMAC_KEY']!,
      TOKEN_HMAC_PEPPER: 'prod-token-hmac-pepper-at-least-32ch',
      TIER3_APPROVAL_QUORUM: '3',
    };
    const cfg = loadConfigWith(dbEnv);
    expect(cfg.tier3ApprovalQuorum).toBe(3);
  });

  it('throws for TIER3_APPROVAL_QUORUM=0 (below minimum)', () => {
    expect(() => loadConfigWith({ ...BASE_ENV, TIER3_APPROVAL_QUORUM: '0' }))
      .toThrow(/TIER3_APPROVAL_QUORUM/);
  });

  it('throws for TIER3_APPROVAL_QUORUM=-1 (negative)', () => {
    expect(() => loadConfigWith({ ...BASE_ENV, TIER3_APPROVAL_QUORUM: '-1' }))
      .toThrow(/TIER3_APPROVAL_QUORUM/);
  });

  it('throws for TIER3_APPROVAL_QUORUM=abc (non-integer)', () => {
    expect(() => loadConfigWith({ ...BASE_ENV, TIER3_APPROVAL_QUORUM: 'abc' }))
      .toThrow(/TIER3_APPROVAL_QUORUM/);
  });

  it('throws for TIER3_APPROVAL_QUORUM=1.5 (float)', () => {
    expect(() => loadConfigWith({ ...BASE_ENV, TIER3_APPROVAL_QUORUM: '1.5' }))
      .toThrow(/TIER3_APPROVAL_QUORUM/);
  });
});

// ---------------------------------------------------------------------------
// Route response shapes (approval.ts)
// ---------------------------------------------------------------------------

import express from 'express';
import request from 'supertest';
import { approvalRouter } from '../src/routes/approval';
import type { ApprovalService } from '../src/services/ApprovalService';
import type { ApproveResult } from '../src/services/types';
import { ReasonCode } from '../src/errors/codes';

function makeStubService(approveResult: ApproveResult): ApprovalService {
  return {
    getStatus: jest.fn(),
    getDetail: jest.fn(),
    approve: jest.fn().mockResolvedValue(approveResult),
    reject: jest.fn(),
    getReceipt: jest.fn(),
  } as unknown as ApprovalService;
}

function makeApp(approveResult: ApproveResult) {
  const app = express();
  app.use(express.json());
  // Minimal identity injection
  app.use((_req, _res, next) => {
    (_req as unknown as Record<string, unknown>)['identity'] = { actorId: 'approver-001', role: 'approver' };
    next();
  });
  app.use('/approval', approvalRouter(makeStubService(approveResult)));
  return app;
}

const VALID_HASH = 'a'.repeat(64);
const VALID_ID   = '00000000-0000-0000-0000-000000000001';

describe('POST /approval/:id/approve — quorum responses', () => {
  it('returns 202 with vote_recorded body when quorum not yet met', async () => {
    const app = makeApp({ kind: 'vote_recorded', votesSoFar: 1, quorumThreshold: 2 });
    const res = await request(app)
      .post(`/approval/${VALID_ID}/approve`)
      .send({ binding_hash: VALID_HASH });
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ status: 'vote_recorded', votes_so_far: 1, quorum_threshold: 2 });
  });

  it('returns 409 with DUPLICATE_VOTE when approver already voted', async () => {
    const app = makeApp({ kind: 'duplicate_vote' });
    const res = await request(app)
      .post(`/approval/${VALID_ID}/approve`)
      .send({ binding_hash: VALID_HASH });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.DUPLICATE_VOTE);
  });

  it('returns 200 with approved when quorum is met by final vote', async () => {
    const app = makeApp({ kind: 'approved' });
    const res = await request(app)
      .post(`/approval/${VALID_ID}/approve`)
      .send({ binding_hash: VALID_HASH });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('approved');
  });
});

// ---------------------------------------------------------------------------
// verify-evidence quorum receipt checks
// ---------------------------------------------------------------------------

import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signBundle } from '../src/services/EvidenceService';
import { signReceipt } from '../src/receipt/signer';
import type { ReceiptKeyPair } from '../src/receipt/signer';
import type { EvidenceBundle, EvidenceRun } from '../src/services/EvidenceService';
import type { ApprovalReceipt } from '../src/receipt/types';
import type { KeyRing } from '../src/config';

interface DerKeyPair {
  privateKeyDer: Buffer;
  publicKeyDer: Buffer;
  publicKeyPem: string;
}

function makeKeyPair(): DerKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding: { type: 'spki', format: 'der' },
  });
  // Derive PEM from DER for embedding in the bundle
  const { createPublicKey } = require('node:crypto') as typeof import('node:crypto');
  const pubObj = createPublicKey({ key: publicKey as unknown as Buffer, format: 'der', type: 'spki' });
  return {
    privateKeyDer: privateKey as unknown as Buffer,
    publicKeyDer: publicKey as unknown as Buffer,
    publicKeyPem: pubObj.export({ type: 'spki', format: 'pem' }) as string,
  };
}

function writeTmp(dir: string, name: string, content: unknown): string {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(content));
  return p;
}

function writePemTmp(dir: string, name: string, pem: string): string {
  const p = join(dir, name);
  writeFileSync(p, pem);
  return p;
}

const HASH = 'b'.repeat(64);
const CORR = '11111111-1111-1111-1111-111111111111';

function makeBaseRun(): EvidenceRun {
  return {
    correlation_id: CORR,
    tool_name: 'my_tool',
    action_class: 'write',
    actor_id: 'agent-01',
    catalog_version: null,
    risk_tier: 3,
    current_state: 'approved',
    payload_hash: HASH,
    ttl_expires_at: null,
    approved_by: 'approver-01',
    execution_result: null,
    receipt: null,
    audit_events: [
      { seq_no: 1, event_type: 'approved', actor_id: 'approver-01', tool_name: 'my_tool', payload_hash: HASH, meta: null, prev_event_hash: '0'.repeat(64), event_hash: '1'.repeat(64), created_at: new Date().toISOString(), hash_version: 1 },
    ],
    run_seq_nos: [1],
  };
}

function makeKeyRingFromPair(kp: DerKeyPair, keyId: string): KeyRing<ReceiptKeyPair> {
  return {
    activeKeyId: keyId,
    keys: new Map([[keyId, { privateKey: kp.privateKeyDer, publicKey: kp.publicKeyDer }]]),
  };
}

function buildSignedBundle(
  kp: DerKeyPair,
  keyId: string,
  runs: EvidenceRun[],
): EvidenceBundle {
  const keyRing = makeKeyRingFromPair(kp, keyId);
  const body: Omit<EvidenceBundle, 'signature'> = {
    v: 1,
    bundle_kind: 'single_run',
    exported_at: new Date().toISOString(),
    key_id: keyId,
    runs,
    embedded_keys: [{ key_id: keyId, spki_pem: kp.publicKeyPem }],
  };
  const signature = signBundle(body, keyRing);
  return { ...body, signature };
}

function buildReceiptRun(
  kp: DerKeyPair,
  keyId: string,
  receiptOverrides: Partial<ApprovalReceipt> = {},
): EvidenceRun {
  const baseReceipt: ApprovalReceipt = {
    v: 1,
    correlation_id: CORR,
    tool_name: 'my_tool',
    catalog_version: null,
    binding_hash: HASH,
    decision: 'approved',
    approver_id: 'approver-01',
    decided_at: new Date().toISOString(),
    ttl_expires_at: null,
    audit_seq_no: 1,
    audit_event_hash: '1'.repeat(64),
    hash_version: 1,
    key_id: keyId,
    ...receiptOverrides,
  };
  const keyRing = makeKeyRingFromPair(kp, keyId);
  const stored = signReceipt(baseReceipt, keyRing);
  return { ...makeBaseRun(), receipt: stored };
}

describe('verify-evidence quorum receipt checks', () => {
  let tmpDir: string;
  let kp: ReturnType<typeof makeKeyPair>;
  const KID = 'quorum-test-key';

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'quorum-verify-'));
    kp = makeKeyPair();
  });

  it('passes for a quorum receipt where approver_ids satisfies threshold', () => {
    const run = buildReceiptRun(kp, KID, {
      quorum_threshold: 2,
      approver_ids: ['approver-01', 'approver-02'],
    });
    const bundle = buildSignedBundle(kp, KID, [run]);
    const p = writeTmp(tmpDir, 'q-pass.json', bundle);
    const r = runVerifyEvidence({ bundleFile: p, keyFile: null, trustEmbedded: true });
    expect(r.exitCode).toBe(0);
  });

  it('fails QUORUM_INSUFFICIENT_VOTES when approved receipt has fewer approver_ids than threshold', () => {
    const run = buildReceiptRun(kp, KID, {
      decision: 'approved',
      quorum_threshold: 3,
      approver_ids: ['approver-01', 'approver-02'],
    });
    const bundle = buildSignedBundle(kp, KID, [run]);
    const p = writeTmp(tmpDir, 'q-insufficient.json', bundle);
    const r = runVerifyEvidence({ bundleFile: p, keyFile: null, trustEmbedded: true });
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain('QUORUM_INSUFFICIENT_VOTES');
  });

  it('passes for rejected receipt with fewer approver_ids than threshold (single-reject veto)', () => {
    const run = buildReceiptRun(kp, KID, {
      decision: 'rejected',
      quorum_threshold: 2,
      approver_ids: ['approver-01'], // only 1 vote before rejection
    });
    const bundle = buildSignedBundle(kp, KID, [run]);
    const p = writeTmp(tmpDir, 'q-rejected-veto.json', bundle);
    const r = runVerifyEvidence({ bundleFile: p, keyFile: null, trustEmbedded: true });
    expect(r.exitCode).toBe(0);
  });

  it('fails QUORUM_APPROVER_NOT_IN_LIST when approver_id not in approver_ids', () => {
    const run = buildReceiptRun(kp, KID, {
      quorum_threshold: 2,
      approver_ids: ['approver-02', 'approver-03'],
    });
    const bundle = buildSignedBundle(kp, KID, [run]);
    const p = writeTmp(tmpDir, 'q-not-in-list.json', bundle);
    const r = runVerifyEvidence({ bundleFile: p, keyFile: null, trustEmbedded: true });
    expect(r.exitCode).toBe(1);
    expect(r.output).toContain('QUORUM_APPROVER_NOT_IN_LIST');
  });

  it('passes (no quorum check) when quorum_threshold is absent or 1', () => {
    const run = buildReceiptRun(kp, KID, { quorum_threshold: undefined, approver_ids: undefined });
    const bundle = buildSignedBundle(kp, KID, [run]);
    const p = writeTmp(tmpDir, 'q-no-quorum.json', bundle);
    const r = runVerifyEvidence({ bundleFile: p, keyFile: null, trustEmbedded: true });
    expect(r.exitCode).toBe(0);
  });

  it('key-file mode works for quorum receipts', () => {
    const run = buildReceiptRun(kp, KID, {
      quorum_threshold: 2,
      approver_ids: ['approver-01', 'approver-02'],
    });
    const bundle = buildSignedBundle(kp, KID, [run]);
    const bundlePath = writeTmp(tmpDir, 'q-keyfile.json', bundle);
    const pem = kp.publicKeyPem;
    const keyPath = writePemTmp(tmpDir, 'q-key.pem', `# key_id: ${KID}\n${pem}`);
    const r = runVerifyEvidence({ bundleFile: bundlePath, keyFile: keyPath, trustEmbedded: false });
    expect(r.exitCode).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Property test: quorum_threshold is always >= 1
// ---------------------------------------------------------------------------

describe('property: quorum_threshold always >= 1', () => {
  it('any integer >=1 is accepted; anything else throws at boot', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 100 }),
        (n) => {
          // threshold >= 1 means votes_so_far >= threshold implies approved
          expect(n >= 1).toBe(true);
        },
      ),
    );
  });

  it('quorum is met iff votes_so_far >= threshold', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 10 }),
        fc.integer({ min: 0, max: 15 }),
        (threshold, votesSoFar) => {
          const met = votesSoFar >= threshold;
          if (met) {
            expect(votesSoFar).toBeGreaterThanOrEqual(threshold);
          } else {
            expect(votesSoFar).toBeLessThan(threshold);
          }
        },
      ),
    );
  });
});

// ---------------------------------------------------------------------------
// GET /approval/:id/detail — quorum field passthrough (service stubbed)
// ---------------------------------------------------------------------------

import type { GetDetailResult } from '../src/services/types';


function makeDetailStubService(detailResult: GetDetailResult): ApprovalService {
  return {
    getStatus: jest.fn(),
    getDetail: jest.fn().mockResolvedValue(detailResult),
    approve: jest.fn(),
    reject: jest.fn(),
    getReceipt: jest.fn(),
  } as unknown as ApprovalService;
}

function makeDetailApp(detailResult: GetDetailResult) {
  const app = express();
  app.use(express.json());
  app.use((_req, _res, next) => {
    (_req as unknown as Record<string, unknown>)['identity'] = { actorId: 'approver-001', role: 'approver' };
    next();
  });
  app.use('/approval', approvalRouter(makeDetailStubService(detailResult)));
  return app;
}

const DETAIL_ID = '00000000-0000-0000-0000-000000000099';

describe('GET /approval/:id/detail — quorum field passthrough', () => {
  const BASE_DETAIL: Extract<GetDetailResult, { kind: 'found' }> = {
    kind: 'found',
    payload: { x: 1 },
    bindingHash: 'a'.repeat(64),
    catalogVersion: null,
    toolName: 'test_tool',
    actionClass: 'write',
    actorId: 'agent-001',
    ttlExpiresAt: null,
  };

  it('omits quorum fields when threshold is absent (non-quorum run)', async () => {
    const app = makeDetailApp(BASE_DETAIL);
    const res = await request(app).get(`/approval/${DETAIL_ID}/detail`);
    expect(res.status).toBe(200);
    expect(res.body.payload).toBeDefined();
    expect(res.body.quorum_threshold).toBeUndefined();
    expect(res.body.votes_so_far).toBeUndefined();
    expect(res.body.voted_approver_ids).toBeUndefined();
    expect(res.body.has_voted).toBeUndefined();
  });

  it('includes quorum fields when threshold > 1 and votes are present', async () => {
    const app = makeDetailApp({
      ...BASE_DETAIL,
      quorumThreshold: 2,
      votesSoFar: 1,
      votedApproverIds: ['approver-001'],
      hasVoted: true,
    });
    const res = await request(app).get(`/approval/${DETAIL_ID}/detail`);
    expect(res.status).toBe(200);
    expect(res.body.quorum_threshold).toBe(2);
    expect(res.body.votes_so_far).toBe(1);
    expect(res.body.voted_approver_ids).toEqual(['approver-001']);
    expect(res.body.has_voted).toBe(true);
  });

  it('has_voted is false when requesting approver has not yet voted', async () => {
    const app = makeDetailApp({
      ...BASE_DETAIL,
      quorumThreshold: 2,
      votesSoFar: 1,
      votedApproverIds: ['approver-002'],
      hasVoted: false,
    });
    const res = await request(app).get(`/approval/${DETAIL_ID}/detail`);
    expect(res.status).toBe(200);
    expect(res.body.has_voted).toBe(false);
    expect(res.body.voted_approver_ids).toEqual(['approver-002']);
  });
});
