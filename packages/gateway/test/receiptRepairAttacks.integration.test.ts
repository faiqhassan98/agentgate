/**
 * Black-box: receipt repair must not be a signing oracle.
 *
 * Every scenario is seeded first, then two BUILT gateways (dist/server.js) start
 * at the same time; their startup repair and sweeper do the rest. Genuine gaps
 * must be repaired once each; everything else must not be signed, and each
 * refusal is logged as a security error naming the check that failed.
 *
 * Each attack says what access it needs (test/helpers/receiptSeed.ts):
 *  - app:   only the agentgate_app role, the gateway's own database login;
 *  - owner: past the table triggers (owner/superuser), but no key;
 *  - key:   events written with the audit key / the gateway's own code. Not
 *           reachable through the API; shows the extra checks hold even then.
 *
 * The same file runs against an older build (PACTRA_SERVER_JS) to show which
 * of these it got wrong.
 */
import { createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { startGateway, waitFor, type GatewayProcess } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';
import { appendAuditEvent } from '../src/audit/writer';
import { verifyReceiptSig } from '../src/receipt/signer';
import {
  ago, CATALOG_VERSION, createIdentity, decide, disableIdentity, dropReceipt, eventsOf, insertDecidedRun,
  insertRawEvent, makeGap, receiptOf, seedProposal, tamperRun, tx, waitReceipt, type SeededRun, type StoredRow,
} from './helpers/receiptSeed';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'attack-app-pw-not-a-secret';
const AUDIT_KEY = 'attack-audit-key-that-is-32-chars!!';
const PEPPER = 'attack-token-pepper-that-is-32-chars!';
const REDACTION = 'attack-redaction-key-32-chars-min!!';
const PAYLOAD = `k1:${'c'.repeat(64)}`;
const READER_TOKEN = 'attack-reader-token-not-a-secret-32ch';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const PUB = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });

let admin: Pool;
let app: Pool;
let signing: GatewayConfig;
let unsigned: GatewayConfig;
let tmp = '';
const gateways: GatewayProcess[] = [];

/** Genuine gaps: the normal receipt, before it was removed. */
const genuine = new Map<string, { run: SeededRun; normal: StoredRow }>();
/** Scenarios that must not be signed: name → correlation ID (and the check that must refuse it). */
const refused = new Map<string, { correlationId: string; check: string }>();
const notCandidates = new Map<string, string>();
let late: { run: SeededRun; normal: StoredRow } | null = null;
/** Genuine decisions next to junk: repaired (migration 026 design: junk is an alert, never a refusal). */
let nextToJunk: { run: SeededRun; junkSeq: number } | null = null;
let extraVoteRun: SeededRun | null = null;

function env(over: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  const save = { ...process.env };
  Object.assign(process.env, over);
  for (const [k, v] of Object.entries(over)) if (v === undefined) delete process.env[k];
  return save;
}

function configFor(signed: boolean): GatewayConfig {
  const saved = env({
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AGENT_ID: undefined, AGENT_TOKEN: undefined, APPROVER_ID: undefined, APPROVER_TOKEN: undefined,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
    EXECUTOR_ENABLED: 'false', TIER3_APPROVAL_QUORUM: '2',
    RECEIPT_SIGNING_KEYS: signed ? `rk1:${PRIV.toString('base64url')}` : undefined,
    RECEIPT_SIGNING_ACTIVE_KEY_ID: signed ? 'rk1' : undefined,
  });
  try {
    const c = loadConfig();
    c.catalogVersion = CATALOG_VERSION;
    return c;
  } finally {
    process.env = saved;
  }
}

function gatewayEnv(): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: join(__dirname, '..', 'config', 'tools.json'),
    IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
    RECEIPT_SIGNING_KEYS: `rk1:${PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    EXECUTOR_ENABLED: 'false', TIER3_APPROVAL_QUORUM: '2',
    EXPIRY_SWEEP_INTERVAL_MS: '1000', EXPIRY_SWEEP_BATCH_SIZE: '2',
    FETCH_STUB_LOG: join(tmp, 'calls.jsonl'),
  };
}

/** A genuine, marked decision whose receipt went missing. */
async function genuineGap(name: string, kind: 'approve' | 'reject', approvers: string[], opts: { quorumThreshold?: number } = {}): Promise<SeededRun> {
  const run = await seedProposal(app, signing, opts);
  await decide(app, signing, run, kind, approvers);
  genuine.set(name, { run, normal: await makeGap(admin, run) });
  return run;
}

/** A genuine, marked decision (receipt removed) that an attack then targets. */
async function targetGap(kind: 'approve' | 'reject' = 'approve', approvers = ['appr-a'], opts: { quorumThreshold?: number } = {}): Promise<SeededRun> {
  const run = await seedProposal(app, signing, opts);
  await decide(app, signing, run, kind, approvers, ago(45)); // older than the genuine gaps: refused rows come first
  await makeGap(admin, run);
  return run;
}

function logLines(gw: GatewayProcess): Array<Record<string, unknown>> {
  return gw.stdout().split('\n').filter(Boolean).flatMap(l => {
    try { return [JSON.parse(l) as Record<string, unknown>]; } catch { return []; }
  });
}

function refusalsFor(gw: GatewayProcess, correlationId: string): Array<Record<string, unknown>> {
  return logLines(gw).filter(l => l['step'] === 'receipt_repair_refused' && l['correlationId'] === correlationId);
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  signing = configFor(true);
  unsigned = configFor(false);
  tmp = mkdtempSync(join(tmpdir(), 'pactra-attacks-'));

  for (const id of ['appr-a', 'appr-b', 'appr-gone']) await createIdentity(admin, signing, id);
  await createIdentity(admin, signing, 'appr-reader', 'approver', createHmac('sha256', PEPPER).update(READER_TOKEN).digest());
  await createIdentity(admin, signing, 'agent-seed', 'agent');

  // ── Genuine gaps (must be repaired) ─────────────────────────────────────
  await genuineGap('single approval', 'approve', ['appr-a']);
  await genuineGap('approver rejection', 'reject', ['appr-b']);
  await genuineGap('quorum approval', 'approve', ['appr-a', 'appr-b'], { quorumThreshold: 2 });

  // Repaired later by the sweeper: its receipt is removed after the gateways start.
  {
    const run = await seedProposal(app, signing);
    await decide(app, signing, run, 'approve', ['appr-b']);
    late = { run, normal: await waitReceipt(admin, run.correlationId) };
  }

  // ── Not candidates at all (must not be signed, nothing to refuse) ───────
  {
    const run = await seedProposal(app, unsigned);
    await decide(app, unsigned, run, 'approve', ['appr-a']); // signing off: no marker, no receipt
    notCandidates.set('decision made while receipt signing was off', run.correlationId);
  }
  {
    const run = await seedProposal(app, signing, { at: ago(0) });
    await decide(app, signing, run, 'approve', ['appr-a'], ago(0)); // fresh: the normal path's
    await makeGap(admin, run);
    notCandidates.set('decision less than two minutes old', run.correlationId);
  }

  // ── owner: run columns changed past the triggers ────────────────────────
  for (const [name, check, set] of [
    ['run row proposer changed', 'proposed_event', { actor_id: 'agent-other' }],
    ['tool name changed', 'tool_name', { tool_name: 'close_issue' }],
    ['payload hash changed', 'payload_hash', { payload_hash: 'b'.repeat(64) }],
    ['catalog version changed', 'catalog_version', { catalog_version: 'cat-evil' }],
    ['TTL changed', 'ttl', { ttl_expires_at: new Date(Date.now() + 30 * 86_400_000) }],
    ['quorum threshold changed', 'quorum_threshold', { quorum_threshold: 3 }],
  ] as const) {
    const run = await targetGap();
    await tamperRun(admin, run.id, set);
    refused.set(name, { correlationId: run.correlationId, check });
  }
  {
    const other = await seedProposal(app, signing);
    const run = await targetGap();
    await tamperRun(admin, run.id, { payload_encrypted: other.ciphertext }); // another run's ciphertext
    refused.set('stored ciphertext swapped for another run\'s', { correlationId: run.correlationId, check: 'payload_ciphertext' });
  }

  // ── app: an extra vote row (proofs count verified vote events only; the row changes nothing) ──
  {
    const run = await targetGap('approve', ['appr-a', 'appr-b'], { quorumThreshold: 2 });
    await app.query(`INSERT INTO quorum_votes (action_run_id, approver_id, via, payload_hash) VALUES ($1, 'appr-gone', NULL, $2)`, [run.id, run.hash]);
    extraVoteRun = run;
  }

  // ── key: events that verify but must still be refused ───────────────────
  {
    // The proposer itself rejects (the API never allows an agent to decide).
    const run = await seedProposal(app, signing, { actor: 'appr-a' });
    await decide(app, signing, run, 'reject', ['appr-a'], ago(45));
    await makeGap(admin, run);
    refused.set('approver is the proposer', { correlationId: run.correlationId, check: 'self_approval' });
  }
  {
    const run = await targetGap('approve', ['appr-ghost']); // no identity at all
    refused.set('approver has no identity', { correlationId: run.correlationId, check: 'approver_not_allowed' });
  }
  {
    await disableIdentity(admin, signing, 'appr-gone');
    const run = await targetGap('approve', ['appr-gone']); // disabled before the decision
    refused.set('approver disabled before the decision', { correlationId: run.correlationId, check: 'approver_not_allowed' });
  }
  {
    // An 'approved' event that is not a pending → approved transition.
    const run = await seedProposal(app, signing);
    await tx(app, async c => {
      await c.query(`UPDATE action_runs SET current_state = 'approved', approved_by = 'appr-a' WHERE id = $1`, [run.id]);
      await appendAuditEvent(c, {
        actionRunId: run.id, correlationId: run.correlationId, eventType: 'approved', actorId: 'appr-a', toolName: 'create_pull_request', payloadHash: run.hash,
        metadata: { from: 'approved', to: 'approved', reason: null, receipt: { key_id: 'rk1', ttl_expires_at: null, quorum_threshold: 1 } },
      }, signing.auditHmacKeys, ago(45));
    });
    refused.set('approved event that is not an approval of a pending run', { correlationId: run.correlationId, check: 'decision' });
  }

  // ── A genuine decision whose successor in the chain is a junk row ───────
  // Before migration 026 this refused the decision (chain_link): one junk insert
  // blocked a genuine receipt forever. Now the junk row is a security alert and the
  // decision, proven by its own HMAC, is repaired.
  {
    const run = await targetGap();
    const junkSeq = await insertRawEvent(app, { runId: randomUUID(), type: 'detail_viewed', actor: 'junk', tool: 'junk',
      payloadHash: '0'.repeat(64), metadata: { correlation_id: 'junk' } });
    nextToJunk = { run, junkSeq };
  }

  // ── app: fake and replayed events ────────────────────────────────────────
  const marker = { key_id: 'rk1', ttl_expires_at: null, quorum_threshold: 1 };
  {
    // The reported attack: an executed run and an 'approved' event whose hash is all f's.
    const fake = await insertDecidedRun(app, signing, { approver: 'appr-a' });
    await insertRawEvent(app, { runId: fake.id, type: 'proposed', actor: 'agent-seed', tool: 'create_pull_request', payloadHash: fake.hash,
      metadata: { idempotency_key: fake.idem, action_class: 'write', risk_tier: 2, catalog_version: CATALOG_VERSION, correlation_id: fake.correlationId } });
    await insertRawEvent(app, { runId: fake.id, type: 'approved', actor: 'appr-a', tool: 'create_pull_request', payloadHash: fake.hash,
      metadata: { from: 'pending_approval', to: 'approved', reason: null, receipt: marker, correlation_id: fake.correlationId } });
    refused.set('fake approved event (all-f hash)', { correlationId: fake.correlationId, check: 'event_hmac' });
  }
  {
    const fake = await insertDecidedRun(app, signing, { approver: 'appr-a' });
    await insertRawEvent(app, { runId: fake.id, type: 'approved', actor: 'appr-a', tool: 'create_pull_request', payloadHash: fake.hash,
      metadata: { from: 'pending_approval', to: 'approved', reason: null, receipt: marker, correlation_id: fake.correlationId }, keyId: 'zz' });
    refused.set('fake approved event (unknown key ID)', { correlationId: fake.correlationId, check: 'event_hmac' });
  }
  {
    // A genuine decision's events, HMACs and all, replayed onto another run.
    const src = genuine.get('single approval')!.run;
    const fake = await insertDecidedRun(app, signing, { approver: 'appr-a' });
    for (const e of await eventsOf(admin, src.id)) {
      if (e['event_type'] !== 'proposed' && e['event_type'] !== 'approved') continue;
      await insertRawEvent(app, {
        runId: fake.id, type: String(e['event_type']), actor: String(e['actor_id']), tool: String(e['tool_name']),
        // prev_event_hash: the head hash, the only one the database accepts (migration 026).
        payloadHash: String(e['payload_hash']), metadata: e['metadata'], eventHash: String(e['event_hash']),
        keyId: String(e['hmac_key_id']), createdAt: e['created_at'] as Date,
      });
    }
    await tamperRun(admin, fake.id, { payload_hash: src.hash });
    refused.set('genuine event HMAC replayed onto another run', { correlationId: fake.correlationId, check: 'event_hmac' });
  }

  // Two instances start at once.
  gateways.push(...await Promise.all([startGateway('D', gatewayEnv()), startGateway('E', gatewayEnv())]));
  await dropReceipt(admin, late!.run.correlationId); // the sweeper's job now

  await waitFor('genuine gaps repaired', async () => {
    for (const { run } of [...genuine.values(), late!, { run: nextToJunk!.run }, { run: extraVoteRun! }]) if (!(await receiptOf(admin, run.correlationId))) return false;
    return true;
  }, 60_000, 250);
  // Every refusal is logged once per instance; wait until both have seen them all.
  await waitFor('refusals logged', () => gateways.every(gw => [...refused.values()].every(r => refusalsFor(gw, r.correlationId).length > 0)), 30_000, 250)
    .catch(() => undefined); // asserted per test below
});

afterAll(async () => {
  await Promise.all(gateways.map(g => g.stop('SIGKILL')));
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

describe('genuine gaps are repaired once, marked as repaired, with the fields a normal receipt has', () => {
  it.each(['single approval', 'approver rejection', 'quorum approval'])('%s', async (name) => {
    const { run, normal } = genuine.get(name)!;
    const repaired = (await receiptOf(admin, run.correlationId))!;
    const { repaired_at, ...rest } = repaired.receipt_json;
    expect(rest).toEqual(normal.receipt_json);
    expect(typeof repaired_at).toBe('string');
    expect(repaired.receipt_json.unverified).toBeUndefined();
    expect(verifyReceiptSig(repaired.receipt_json, repaired.signature, PUB)).toBe(true);
    const { rows } = await admin.query('SELECT count(*)::int AS n FROM approval_receipts WHERE correlation_id = $1', [run.correlationId]);
    expect(rows[0].n).toBe(1);
  });

  it('a gap that appears after startup is repaired by the sweeper', async () => {
    const repaired = (await receiptOf(admin, late!.run.correlationId))!;
    const { repaired_at, ...rest } = repaired.receipt_json;
    expect(rest).toEqual(late!.normal.receipt_json);
    expect(typeof repaired_at).toBe('string');
  });

  it('GET /approval/:id/receipt serves the repaired receipt with its mark', async () => {
    const { run } = genuine.get('single approval')!;
    const res = await fetch(`${gateways[0]!.base}/approval/${run.correlationId}/receipt`, { headers: { Authorization: `Bearer ${READER_TOKEN}` } });
    expect(res.status).toBe(200);
    const body = await res.json() as { receipt: { repaired_at?: unknown }; signature: string };
    expect(typeof body.receipt.repaired_at).toBe('string');
    expect(verifyReceiptSig(body.receipt as never, body.signature, PUB)).toBe(true);
  });
});

describe('what must not be signed', () => {
  it.each([...['decision made while receipt signing was off', 'decision less than two minutes old']])('%s: no receipt, nothing refused', async (name) => {
    const id = notCandidates.get(name)!;
    expect(await receiptOf(admin, id)).toBeUndefined();
    for (const gw of gateways) expect(refusalsFor(gw, id)).toEqual([]);
  });

  it.each([
    'fake approved event (all-f hash)',
    'fake approved event (unknown key ID)',
    'genuine event HMAC replayed onto another run',
    'run row proposer changed',
    'tool name changed',
    'payload hash changed',
    'catalog version changed',
    'stored ciphertext swapped for another run\'s',
    'TTL changed',
    'quorum threshold changed',
    'approver is the proposer',
    'approver has no identity',
    'approver disabled before the decision',
    'approved event that is not an approval of a pending run',
  ])('%s: refused, logged as a security error with the failed check', async (name) => {
    const { correlationId, check } = refused.get(name)!;
    expect(await receiptOf(admin, correlationId)).toBeUndefined();
    for (const gw of gateways) {
      const lines = refusalsFor(gw, correlationId);
      expect(lines).toHaveLength(1); // once per instance, not every cycle
      expect(lines[0]).toMatchObject({ level: 50, security: true, check });
    }
  });

  it('a genuine decision next to a junk row is repaired; the junk row is a security alert, not a refusal', async () => {
    const { run, junkSeq } = nextToJunk!;
    const r = (await receiptOf(admin, run.correlationId))!;
    expect(r.receipt_json.repaired_at).toEqual(expect.any(String));
    expect(verifyReceiptSig(r.receipt_json, r.signature, PUB)).toBe(true);
    for (const gw of gateways) expect(refusalsFor(gw, run.correlationId)).toEqual([]);
    // Logged by the instance that proved it (the other may find the receipt already stored).
    const alerts = gateways.flatMap(gw => logLines(gw)).filter(l => l['step'] === 'audit_neighbour_invalid' && l['seqNo'] === junkSeq);
    expect(alerts.length).toBeGreaterThan(0);
    expect(alerts[0]).toMatchObject({ level: 50, security: true });
  });

  it('an extra quorum_votes row changes nothing: the receipt names the verified voters only', async () => {
    const r = (await receiptOf(admin, extraVoteRun!.correlationId))!;
    expect(r.receipt_json.approver_ids).toEqual(['appr-a', 'appr-b']);
    expect(verifyReceiptSig(r.receipt_json, r.signature, PUB)).toBe(true);
    for (const gw of gateways) expect(refusalsFor(gw, extraVoteRun!.correlationId)).toEqual([]);
  });

  it('refused rows did not hold up the genuine ones, and the gateways stayed up', () => {
    for (const gw of gateways) {
      expect(gw.exit()).toBeNull();
      expect(gw.stderr()).toBe('');
      expect(gw.stdout()).not.toContain('receipt_repair_failed');
    }
  });

  it('nothing in the logs carries a key', () => {
    const all = gateways.map(g => g.stdout()).join('\n');
    expect(all).not.toContain(AUDIT_KEY);
    expect(all).not.toContain(PRIV.toString('base64url'));
    expect(all).not.toContain(READER_TOKEN);
  });
});
