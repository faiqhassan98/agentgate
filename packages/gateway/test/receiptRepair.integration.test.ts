/**
 * Integration tests: receipt repair, in process (src/receipt/repair.ts and the
 * repair-receipts CLI, src/cli/repair-receipts.ts).
 *
 * The attacks repair must refuse are in receiptRepairAttacks.integration.test.ts
 * (black box, against built gateways). This file covers the rest:
 *  - a repaired receipt is the normal receipt plus repaired_at (signed);
 *  - decisions made while signing was off (no receipt marker) are never repaired
 *    automatically; fresh decisions are left to the normal path;
 *  - the env-mode approver check;
 *  - one row that can't be processed doesn't block the others; an unavailable
 *    database is rethrown; signing off does nothing;
 *  - concurrent repairs store each receipt once;
 *  - repair-receipts: --dry-run writes nothing and lists what would be signed
 *    and refused; --confirm signs; backfilled receipts list `unverified`, and
 *    the API, verify-receipt and verify-evidence show both kinds.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApprovalService } from '../src/services/ApprovalService';
import { createEvidenceService } from '../src/services/EvidenceService';
import {
  findCandidates, proveDecision, repairContext, repairMissingReceipts, resetRepairMemory_TEST_ONLY,
  type Candidate, type RepairContext,
} from '../src/receipt/repair';
import { parseRepairArgs, runRepairReceipts, type RepairReceiptsArgs } from '../src/cli/repair-receipts';
import { runVerifyReceipt } from '../src/cli/verify-receipt';
import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { verifyReceiptSig } from '../src/receipt/signer';
import { logger } from '../src/logger';
import {
  ago, CATALOG_VERSION, createIdentity, decide, makeGap, receiptOf, seedProposal, waitReceipt, type SeededRun,
} from './helpers/receiptSeed';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const PUB = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });
const PUB_PEM = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' })).export({ format: 'pem', type: 'spki' }) as string;

let pool: Pool;
let signing: GatewayConfig;   // db identity mode, receipts on
let unsigned: GatewayConfig;  // same, receipts off: decisions made here have no marker and no receipt
let envMode: GatewayConfig;   // env identity mode, receipts on
let ctx: RepairContext;
let tmp = '';

function configFor(over: Record<string, string | undefined>): GatewayConfig {
  const saved = { ...process.env };
  const base: Record<string, string | undefined> = {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: 'repair-token-pepper-that-is-32-chars!',
    AGENT_ID: undefined, AGENT_TOKEN: undefined, APPROVER_ID: undefined, APPROVER_TOKEN: undefined,
    AUDIT_HMAC_KEYS: 'k1:repair-audit-key-that-is-32-chars!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'e'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'repair-redaction-key-that-32-chars!', EXECUTOR_ENABLED: 'false', TIER3_APPROVAL_QUORUM: '2',
    RECEIPT_SIGNING_KEYS: `rk1:${PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    ...over,
  };
  for (const [k, v] of Object.entries(base)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
  try {
    const c = loadConfig();
    c.catalogVersion = CATALOG_VERSION;
    return c;
  } finally {
    process.env = saved;
  }
}

/** The candidate row for one run (any age, marked or not). */
async function candidateFor(run: SeededRun): Promise<Candidate> {
  const all = await findCandidates(pool, { since: null, until: null, includeUnmarked: true, skip: [], after: null, limit: 10_000, minAgeSeconds: 0 });
  const c = all.find(x => x.correlation_id === run.correlationId);
  if (!c) throw new Error('not a candidate');
  return c;
}

/** Runs repair until a pass examines nothing new (minimum age off: decisions here are seeded in the past anyway). */
async function repairAll(p: Pool = pool, c: RepairContext | undefined = ctx): Promise<number> {
  let stored = 0;
  for (let i = 0; i < 50; i++) {
    const s = await repairMissingReceipts(p, c, 100, { minAgeSeconds: 0 });
    stored += s.stored;
    if (s.examined < 100) break;
  }
  return stored;
}

beforeAll(async () => {
  signing = configFor({});
  unsigned = configFor({ RECEIPT_SIGNING_KEYS: undefined, RECEIPT_SIGNING_ACTIVE_KEY_ID: undefined });
  envMode = configFor({
    IDENTITY_TABLE_MODE: undefined, TOKEN_HMAC_PEPPER: undefined, TIER3_APPROVAL_QUORUM: '1',
    AGENT_ID: 'agent-seed', AGENT_TOKEN: 'repair-agent-token-that-is-32-chars!',
    APPROVER_ID: 'env-approver', APPROVER_TOKEN: 'repair-approver-token-that-is-32ch!',
  });
  ctx = repairContext(signing)!;
  pool = new Pool({ connectionString: DB_URL, max: 10 });
  await resetAndMigrate(pool);
  for (const id of ['appr-1', 'appr-2']) await createIdentity(pool, signing, id);
  await createIdentity(pool, signing, 'agent-seed', 'agent');
  tmp = mkdtempSync(join(tmpdir(), 'pactra-repair-'));
});

beforeEach(() => resetRepairMemory_TEST_ONLY());

afterAll(async () => {
  await pool.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

describe('repairMissingReceipts', () => {
  it('a repaired receipt is the normal receipt plus repaired_at, signed (single approval, rejection, quorum)', async () => {
    const single = await seedProposal(pool, signing);
    await decide(pool, signing, single, 'approve', ['appr-1']);
    const rejected = await seedProposal(pool, signing);
    await decide(pool, signing, rejected, 'reject', ['appr-1']);
    const quorum = await seedProposal(pool, signing, { quorumThreshold: 2 });
    await decide(pool, signing, quorum, 'approve', ['appr-1', 'appr-2']);

    const normals = new Map<string, Awaited<ReturnType<typeof makeGap>>>();
    for (const run of [single, rejected, quorum]) normals.set(run.correlationId, await makeGap(pool, run));
    await repairAll();

    for (const run of [single, rejected, quorum]) {
      const normal = normals.get(run.correlationId)!;
      expect(normal.receipt_json.repaired_at).toBeUndefined();
      const repaired = (await receiptOf(pool, run.correlationId))!;
      const { repaired_at, ...rest } = repaired.receipt_json;
      expect(rest).toEqual(normal.receipt_json);
      expect(typeof repaired_at).toBe('string');
      expect(repaired.receipt_json.unverified).toBeUndefined();
      expect(repaired.key_id).toBe(normal.key_id);
      expect(verifyReceiptSig(repaired.receipt_json, repaired.signature, PUB)).toBe(true);
      // repaired_at is signed: removing it breaks the signature.
      expect(verifyReceiptSig(rest as typeof repaired.receipt_json, repaired.signature, PUB)).toBe(false);
    }
    expect((await receiptOf(pool, quorum.correlationId))!.receipt_json)
      .toMatchObject({ approver_id: 'appr-2', approver_ids: ['appr-1', 'appr-2'], quorum_threshold: 2 });
    // Idempotent.
    expect(await repairAll()).toBe(0);
  });

  it('never repairs automatically: unmarked decisions (signing off), pending runs, non-approver rejections', async () => {
    const unmarked = await seedProposal(pool, unsigned);
    await decide(pool, unsigned, unmarked, 'approve', ['appr-1']);
    const unmarkedReject = await seedProposal(pool, unsigned);
    await decide(pool, unsigned, unmarkedReject, 'reject', ['appr-1']);
    const pending = await seedProposal(pool, signing);
    // Third wrong-hash strike rejects with PAYLOAD_HASH_MISMATCH: no receipt on the normal path either.
    const struck = await seedProposal(pool, signing);
    const svc = createApprovalService(pool, signing, ago(30));
    for (let i = 0; i < 3; i++) {
      expect(await svc.approve({ approverId: 'appr-1', correlationId: struck.correlationId, bindingHash: 'f'.repeat(64) }))
        .toEqual({ kind: 'payload_hash_mismatch' });
    }
    for (let i = 0; i < 5; i++) await repairMissingReceipts(pool, ctx, 100);
    await repairAll(); // minimum age off: still not the unmarked/pending/struck ones
    for (const r of [unmarked, unmarkedReject, pending, struck]) expect(await receiptOf(pool, r.correlationId)).toBeUndefined();

    // Unmarked decisions are refused by the proof itself too, not only left out by the query.
    expect(await proveDecision(pool, ctx, await candidateFor(unmarked), { allowUnmarked: false }))
      .toMatchObject({ ok: false, check: 'marker' });
  });

  it('a fresh decision gets no repaired receipt within the minimum age', async () => {
    const fresh = await seedProposal(pool, signing, { at: ago(1) });
    await decide(pool, signing, fresh, 'approve', ['appr-1'], { now: () => new Date() });
    await makeGap(pool, fresh);
    for (let i = 0; i < 5; i++) await repairMissingReceipts(pool, ctx, 100);
    expect(await receiptOf(pool, fresh.correlationId)).toBeUndefined();
    await repairMissingReceipts(pool, ctx, 100, { minAgeSeconds: 0 });
    expect((await receiptOf(pool, fresh.correlationId))?.receipt_json.repaired_at).toEqual(expect.any(String));
  });

  it('env identity mode: only the configured approver passes', async () => {
    const envCtx = repairContext(envMode)!;
    const good = await seedProposal(pool, envMode);
    await decide(pool, envMode, good, 'approve', ['env-approver']);
    await makeGap(pool, good);
    const other = await seedProposal(pool, envMode);
    await decide(pool, envMode, other, 'approve', ['someone-else']);
    await makeGap(pool, other);
    expect(await proveDecision(pool, envCtx, await candidateFor(good), { allowUnmarked: false })).toMatchObject({ ok: true });
    expect(await proveDecision(pool, envCtx, await candidateFor(other), { allowUnmarked: false }))
      .toMatchObject({ ok: false, check: 'approver_not_allowed' });
  });

  it('a row that cannot be processed does not block the others; it is logged and retried later', async () => {
    const runs: SeededRun[] = [];
    for (let i = 0; i < 3; i++) {
      const r = await seedProposal(pool, signing, { at: ago(200 + i) });
      await decide(pool, signing, r, 'approve', ['appr-1'], ago(199 - i)); // oldest decision first = the bad one
      await makeGap(pool, r);
      runs.push(r);
    }
    const bad = runs[0]!;
    const err = Object.assign(new Error('invalid input syntax'), { code: '22P02' });
    const broken = new Proxy(pool, {
      get(target, prop, recv) {
        if (prop !== 'query') return Reflect.get(target, prop, recv) as unknown;
        return (sql: unknown, params?: unknown[]) => {
          if (typeof sql === 'string' && sql.includes('audit_events WHERE action_run_id = $1') && params?.[0] === bad.id) {
            return Promise.reject(err);
          }
          return target.query(sql as string, params);
        };
      },
    });
    const errorSpy = jest.spyOn(logger, 'error');
    try {
      await repairAll(broken);
      for (const r of runs.slice(1)) expect(await receiptOf(pool, r.correlationId)).toBeDefined();
      expect(await receiptOf(pool, bad.correlationId)).toBeUndefined();
      const failed = errorSpy.mock.calls.filter(c => (c[0] as { step?: string }).step === 'receipt_repair_failed');
      expect(failed).toHaveLength(1);
      expect(failed[0]![0]).toMatchObject({ correlationId: bad.correlationId });
      // Skipped for a while (no error storm), then retried (here: memory reset).
      await repairAll(broken);
      expect(errorSpy.mock.calls.filter(c => (c[0] as { step?: string }).step === 'receipt_repair_failed')).toHaveLength(1);
    } finally {
      errorSpy.mockRestore();
    }
    resetRepairMemory_TEST_ONLY();
    await repairAll();
    expect((await receiptOf(pool, bad.correlationId))?.receipt_json.repaired_at).toEqual(expect.any(String));
  });

  it('rethrows when the database is unavailable', async () => {
    const r = await seedProposal(pool, signing);
    await decide(pool, signing, r, 'approve', ['appr-1']);
    await makeGap(pool, r);
    const down = Object.assign(new Error('connect ENETUNREACH'), { code: 'ENETUNREACH' });
    const broken = new Proxy(pool, {
      get(target, prop, recv) {
        if (prop !== 'query') return Reflect.get(target, prop, recv) as unknown;
        return (sql: unknown, params?: unknown[]) => (
          typeof sql === 'string' && sql.includes('audit_events WHERE action_run_id = $1')
            ? Promise.reject(down) : target.query(sql as string, params));
      },
    });
    await expect(repairMissingReceipts(broken, ctx, 100, { minAgeSeconds: 0 })).rejects.toBe(down);
    await repairAll();
    expect(await receiptOf(pool, r.correlationId)).toBeDefined();
  });

  it('with signing off it does nothing, not even a query', async () => {
    const spy = jest.spyOn(pool, 'query');
    expect(await repairMissingReceipts(pool, repairContext(unsigned), 100)).toEqual({ examined: 0, stored: 0 });
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });

  it('two instances repairing at once store each receipt exactly once', async () => {
    const runs: SeededRun[] = [];
    for (let i = 0; i < 8; i++) {
      const r = await seedProposal(pool, signing);
      await decide(pool, signing, r, 'approve', ['appr-1']);
      await makeGap(pool, r);
      runs.push(r);
    }
    const other = new Pool({ connectionString: DB_URL, max: 4 });
    try {
      const stats = await Promise.all([
        repairMissingReceipts(pool, ctx, 100, { minAgeSeconds: 0 }),
        repairMissingReceipts(other, ctx, 100, { minAgeSeconds: 0 }),
        repairMissingReceipts(other, ctx, 100, { minAgeSeconds: 0 }),
      ]);
      expect(stats.reduce((a, s) => a + s.stored, 0)).toBe(runs.length);
    } finally {
      await other.end();
    }
    for (const r of runs) {
      const { rows } = await pool.query('SELECT receipt_json, signature FROM approval_receipts WHERE correlation_id = $1', [r.correlationId]);
      expect(rows).toHaveLength(1);
      expect(verifyReceiptSig(rows[0].receipt_json, rows[0].signature, PUB)).toBe(true);
    }
  });
});

describe('repair-receipts CLI', () => {
  it('parses arguments: exactly one of --dry-run/--confirm, --since required, bounded --limit', () => {
    const since = '2026-01-01T00:00:00Z';
    expect(parseRepairArgs(['--since', since])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run', '--confirm', '--since', since])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run'])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run', '--since', 'yesterday'])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run', '--since', since, '--until', since])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run', '--since', since, '--limit', '0'])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run', '--since', since, '--limit', '10001'])).toHaveProperty('error');
    expect(parseRepairArgs(['--dry-run', '--since', since, '--bogus'])).toHaveProperty('error');
    expect(parseRepairArgs(['--confirm', '--since', since, '--include-unmarked', '--limit', '5'])).toEqual({
      mode: 'confirm', since: new Date(since), until: null, includeUnmarked: true, limit: 5,
    });
    expect(parseRepairArgs(['--dry-run', '--since', since])).toMatchObject({ mode: 'dry-run', includeUnmarked: false, limit: 1000 });
  });

  it('backfill: --dry-run lists and writes nothing; --confirm signs with `unverified`; API and verifiers show both kinds', async () => {
    // Decisions in their own window, 10 days ago: outside the automatic look-back as well.
    const at = (m: number) => ago(14_400 + m);
    const okApprove = await seedProposal(pool, unsigned, { at: at(10) });
    const okReject = await seedProposal(pool, unsigned, { at: at(8) });
    // These two proposals predate correlation binding (as if proposed before migration 026,
    // decided after it): their TTL and quorum threshold can't be proven, so a backfilled
    // receipt lists them as unverified. Proposals after the cutoff prove both.
    await pool.query('UPDATE audit_binding_cutoff SET seq_no = (SELECT seq_no FROM audit_chain_head WHERE id = 1) WHERE id = 1');
    await decide(pool, unsigned, okApprove, 'approve', ['appr-1'], at(9));
    await decide(pool, unsigned, okReject, 'reject', ['appr-2'], at(7));
    const noIdentity = await seedProposal(pool, unsigned, { at: at(6) });
    await decide(pool, unsigned, noIdentity, 'approve', ['nobody'], at(5));
    const marked = await seedProposal(pool, signing, { at: at(4) });
    await decide(pool, signing, marked, 'approve', ['appr-1'], at(3));
    await makeGap(pool, marked);
    const window = { since: at(11).now(), until: at(2).now() };
    const args = (over: Partial<RepairReceiptsArgs>): RepairReceiptsArgs =>
      ({ mode: 'dry-run', includeUnmarked: true, limit: 1000, ...window, ...over });

    // Automatic repair leaves all of them alone (too old; unmarked).
    await repairAll();
    for (const r of [okApprove, okReject, noIdentity, marked]) expect(await receiptOf(pool, r.correlationId)).toBeUndefined();

    // Without --include-unmarked only the marked one is listed.
    const markedOnly = await runRepairReceipts(pool, ctx, args({ includeUnmarked: false }));
    expect(markedOnly.exitCode).toBe(0);
    const mo = JSON.parse(markedOnly.output);
    expect(mo.would_sign.map((x: { correlation_id: string }) => x.correlation_id)).toEqual([marked.correlationId]);
    expect(mo.would_sign[0]).toMatchObject({ marked: true, unverified: [] });

    const dry = await runRepairReceipts(pool, ctx, args({}));
    expect(dry.exitCode).toBe(1); // something refused
    const d = JSON.parse(dry.output);
    expect(d).toMatchObject({ ok: false, mode: 'dry-run', include_unmarked: true, errors: [], more: false });
    expect(d.would_sign).toEqual([
      expect.objectContaining({ correlation_id: okApprove.correlationId, decision: 'approved', approver_id: 'appr-1', marked: false, unverified: ['quorum_threshold', 'ttl_expires_at'] }),
      expect.objectContaining({ correlation_id: okReject.correlationId, decision: 'rejected', approver_id: 'appr-2', marked: false }),
      expect.objectContaining({ correlation_id: marked.correlationId, marked: true, unverified: [] }),
    ]);
    expect(d.refused).toEqual([{ correlation_id: noIdentity.correlationId, check: 'approver_not_allowed', detail: expect.any(String) }]);
    for (const r of [okApprove, okReject, noIdentity, marked]) expect(await receiptOf(pool, r.correlationId)).toBeUndefined();

    // --limit stops early and says there is more.
    const limited = JSON.parse((await runRepairReceipts(pool, ctx, args({ limit: 1 }))).output);
    expect(limited.would_sign).toHaveLength(1);
    expect(limited.more).toBe(true);

    const conf = await runRepairReceipts(pool, ctx, args({ mode: 'confirm' }));
    expect(conf.exitCode).toBe(1);
    const c = JSON.parse(conf.output);
    expect(c.signed.map((x: { correlation_id: string }) => x.correlation_id))
      .toEqual([okApprove.correlationId, okReject.correlationId, marked.correlationId]);
    expect(c.refused).toHaveLength(1);
    expect(await receiptOf(pool, noIdentity.correlationId)).toBeUndefined();

    const backfilled = (await receiptOf(pool, okApprove.correlationId))!;
    expect(backfilled.receipt_json).toMatchObject({ decision: 'approved', approver_id: 'appr-1', unverified: ['quorum_threshold', 'ttl_expires_at'], repaired_at: expect.any(String) });
    expect(verifyReceiptSig(backfilled.receipt_json, backfilled.signature, PUB)).toBe(true);
    const { unverified: _u, ...noUnverified } = backfilled.receipt_json;
    expect(verifyReceiptSig(noUnverified, backfilled.signature, PUB)).toBe(false);
    expect((await receiptOf(pool, marked.correlationId))!.receipt_json.unverified).toBeUndefined();

    // A second --confirm finds nothing new to sign.
    const again = JSON.parse((await runRepairReceipts(pool, ctx, args({ mode: 'confirm' }))).output);
    expect(again.signed).toEqual([]);

    // API: the stored receipt carries both fields.
    const api = await createApprovalService(pool, signing).getReceipt(okApprove.correlationId);
    expect(api).toMatchObject({ kind: 'found', stored: { receipt: { repaired_at: expect.any(String), unverified: ['quorum_threshold', 'ttl_expires_at'] } } });

    // verify-receipt shows the kind.
    const keyFile = join(tmp, 'pub.pem');
    writeFileSync(keyFile, PUB_PEM);
    const vr = async (correlationId: string) => {
      const r = (await receiptOf(pool, correlationId))!;
      const f = join(tmp, `${correlationId}.json`);
      writeFileSync(f, JSON.stringify({ receipt: r.receipt_json, signature: r.signature }));
      return runVerifyReceipt({ receiptFile: f, publicKeyFile: keyFile });
    };
    const vBack = await vr(okApprove.correlationId);
    expect(vBack.exitCode).toBe(0);
    expect(JSON.parse(vBack.output)).toMatchObject({ ok: true, repaired: true, repaired_at: expect.any(String), unverified: ['quorum_threshold', 'ttl_expires_at'] });
    const vMarked = JSON.parse((await vr(marked.correlationId)).output);
    expect(vMarked).toMatchObject({ ok: true, repaired: true, unverified: [] });
    const normalRun = await seedProposal(pool, signing);
    await decide(pool, signing, normalRun, 'approve', ['appr-1']);
    await waitReceipt(pool, normalRun.correlationId);
    expect(JSON.parse((await vr(normalRun.correlationId)).output)).toMatchObject({ ok: true, repaired: false, repaired_at: null, unverified: [] });

    // verify-evidence lists repaired receipts (the rejected run is terminal, so it can be exported).
    const bundle = await createEvidenceService(pool, signing).getRunEvidence(okReject.correlationId, 'appr-1');
    expect(bundle).not.toBeNull();
    expect(bundle).not.toBe('not_terminal');
    const bundleFile = join(tmp, 'bundle.json');
    writeFileSync(bundleFile, JSON.stringify(bundle));
    const evidenceKeyFile = join(tmp, 'evidence-keys.pem');
    writeFileSync(evidenceKeyFile, `# key_id: rk1\n${PUB_PEM}`);
    const ve = runVerifyEvidence({ bundleFile, keyFile: evidenceKeyFile, trustEmbedded: false });
    expect({ exitCode: ve.exitCode, output: ve.exitCode === 0 ? '' : ve.output }).toEqual({ exitCode: 0, output: '' });
    expect(JSON.parse(ve.output).repaired_receipts).toEqual([
      { correlation_id: okReject.correlationId, repaired_at: expect.any(String), unverified: ['quorum_threshold', 'ttl_expires_at'] },
    ]);
    await pool.query('UPDATE audit_binding_cutoff SET seq_no = 0 WHERE id = 1');
  });

  it('--include-legacy: a decision from before correlation binding is signed only on request, with correlation_id listed as unverified', async () => {
    const at = (m: number) => ago(14_800 + m);
    const run = await seedProposal(pool, unsigned, { at: at(4) });
    await decide(pool, unsigned, run, 'approve', ['appr-1'], at(3));
    // Proposal and decision both before the cutoff (as if made before migration 026).
    await pool.query('UPDATE audit_binding_cutoff SET seq_no = (SELECT seq_no FROM audit_chain_head WHERE id = 1) WHERE id = 1');
    try {
      const window = { since: at(5).now(), until: at(1).now() };
      const base: RepairReceiptsArgs = { mode: 'dry-run', includeUnmarked: true, limit: 1000, ...window };

      // Without the flag it isn't even a candidate: nothing listed, nothing refused.
      const without = JSON.parse((await runRepairReceipts(pool, ctx, base)).output);
      expect(without).toMatchObject({ would_sign: [], refused: [], include_legacy: false });
      expect(parseRepairArgs(['--dry-run', '--since', window.since.toISOString(), '--include-legacy'])).toMatchObject({ includeLegacy: true });

      const dry = JSON.parse((await runRepairReceipts(pool, ctx, { ...base, includeLegacy: true })).output);
      expect(dry).toMatchObject({ include_legacy: true, refused: [] });
      expect(dry.would_sign).toEqual([expect.objectContaining({
        correlation_id: run.correlationId, decision: 'approved', unverified: ['correlation_id', 'quorum_threshold', 'ttl_expires_at'],
      })]);
      expect(await receiptOf(pool, run.correlationId)).toBeUndefined();

      const conf = JSON.parse((await runRepairReceipts(pool, ctx, { ...base, mode: 'confirm', includeLegacy: true })).output);
      expect(conf.signed.map((x: { correlation_id: string }) => x.correlation_id)).toEqual([run.correlationId]);
      const r = (await receiptOf(pool, run.correlationId))!;
      expect(r.receipt_json.unverified).toEqual(['correlation_id', 'quorum_threshold', 'ttl_expires_at']);
      expect(verifyReceiptSig(r.receipt_json, r.signature, PUB)).toBe(true);
    } finally {
      await pool.query('UPDATE audit_binding_cutoff SET seq_no = 0 WHERE id = 1');
    }
  });

  it('backfill of an unmarked decision on a bound proposal proves TTL and quorum (nothing unverified)', async () => {
    const at = (m: number) => ago(14_600 + m);
    const run = await seedProposal(pool, unsigned, { at: at(2) });
    await decide(pool, unsigned, run, 'approve', ['appr-1'], at(1));
    const res = await runRepairReceipts(pool, ctx, { mode: 'confirm', includeUnmarked: true, limit: 1000, since: at(3).now(), until: at(0).now() });
    expect(JSON.parse(res.output).signed.map((x: { correlation_id: string }) => x.correlation_id)).toEqual([run.correlationId]);
    const r = (await receiptOf(pool, run.correlationId))!;
    expect(r.receipt_json.unverified).toBeUndefined();
    expect(r.receipt_json).toMatchObject({ ttl_expires_at: expect.any(String), repaired_at: expect.any(String) });
  });
});
