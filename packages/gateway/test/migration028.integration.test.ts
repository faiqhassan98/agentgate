/**
 * Migration 028, upgrading a database the login attacked before it (at 027,
 * when it could still choose receipt ids):
 *
 *  - ids are renumbered 1..N in their old order; the next id is N+1, so rows
 *    the login put at the sequence's next ids (or at the top of the range)
 *    don't collide with new receipts;
 *  - the legacy cutoff is N, fixed: every untagged row up to it is searched (a
 *    genuine receipt behind 1001 junk rows with lower ids is found), untagged
 *    rows after it never are, not even one with a valid signature;
 *  - receipts written since are in their decision's slot (decision_seq_no,
 *    slot_tag), which holds one row: repair stores one receipt for a decision
 *    however often it runs, and the login can't copy a row into the slot;
 *  - the login can't set id or created_at, use the sequence, or write the cutoff;
 *  - action_runs from before keep their idempotency keys ('legacy'); no new
 *    row can claim 'legacy' and the tag can't be changed;
 *  - tool_catalogs and execution claims from before are kept.
 */
import { createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { addPre032ByteSize, applyMigration, dropPre032ByteSize, resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { startGateway } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';
import {
  findCandidates, findReceipt, insertReceipt, proveDecision, receiptKeysOf, repairContext, repairMissingReceipts,
  resetRepairMemory_TEST_ONLY, type DecisionRef,
} from '../src/receipt/repair';
import { signReceipt, verifyReceiptSig } from '../src/receipt/signer';
import { receiptSlotTag } from '../src/audit/tags';
import type { ApprovalReceipt } from '../src/receipt/types';
import { CATALOG_VERSION, createIdentity, decide, insertRawEvent, seedProposal, type SeededRun } from './helpers/receiptSeed';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'mig028-app-pw-not-a-secret';
const PEPPER = 'mig028-token-pepper-that-is-32-chars';
const AUDIT = 'k1:mig028-audit-key-that-is-32-chars!';
const REDACTION = 'mig028-redaction-key-that-32-chars!';
const AGENT_TOKEN = 'mig028-agent-token-not-a-secret-32c';
const APPROVER_TOKEN = 'mig028-approver-token-not-secret-32';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const PUB = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let tmp = '';
let catalogPath = '';

const tokenHash = (t: string) => createHmac('sha256', PEPPER).update(t).digest();

function configFor(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: AUDIT, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
    EXECUTOR_ENABLED: 'false', TIER3_APPROVAL_QUORUM: '2',
    RECEIPT_SIGNING_KEYS: `rk1:${PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
  });
  for (const k of ['AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN']) delete process.env[k];
  try {
    const c = loadConfig();
    c.catalogVersion = CATALOG_VERSION;
    return c;
  } finally { process.env = saved; }
}

function gatewayEnv(): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: catalogPath,
    IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER, TIER3_APPROVAL_QUORUM: '2',
    AUDIT_HMAC_KEYS: AUDIT, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
    RECEIPT_SIGNING_KEYS: `rk1:${PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    EXECUTOR_ENABLED: 'false', EXPIRY_SWEEP_INTERVAL_MS: '1000',
  };
}

async function decisionRef(run: SeededRun): Promise<DecisionRef> {
  const { rows } = await admin.query<{ seq_no: string; event_hash: string; hmac_key_id: string }>(
    `SELECT seq_no, event_hash, hmac_key_id FROM audit_events WHERE action_run_id = $1 AND event_type = 'approved'`, [run.id]);
  return { correlationId: run.correlationId, decision: 'approved', seqNo: Number(rows[0]!.seq_no), eventHash: rows[0]!.event_hash, hmacKeyId: rows[0]!.hmac_key_id };
}

/** The receipt repair would sign for this decision (proven from the audit chain). */
async function provenReceipt(run: SeededRun): Promise<ApprovalReceipt> {
  const all = await findCandidates(admin, { since: null, until: null, includeUnmarked: true, skip: [], after: null, limit: 10_000, minAgeSeconds: 0 });
  const c = all.find(x => x.correlation_id === run.correlationId)!;
  const p = await proveDecision(admin, repairContext(config)!, c, { allowUnmarked: false });
  if (!p.ok) throw new Error(`not proven: ${p.check}`);
  return p.receipt;
}

const junkJson = (d: DecisionRef) => JSON.stringify({ v: 1, correlation_id: d.correlationId, decision: 'approved', approver_id: 'appr-a', audit_seq_no: d.seqNo, audit_event_hash: d.eventHash, key_id: 'rk1' });

async function rowsFor(d: DecisionRef): Promise<{ rows: number; valid: number; tagged: number }> {
  const { rows } = await admin.query<{ receipt_json: ApprovalReceipt; signature: string; slot_tag: string | null }>(
    'SELECT receipt_json, signature, slot_tag FROM approval_receipts WHERE decision_seq_no = $1', [d.seqNo]);
  return {
    rows: rows.length,
    valid: rows.filter(r => { try { return verifyReceiptSig(r.receipt_json, r.signature, PUB); } catch { return false; } }).length,
    tagged: rows.filter(r => r.slot_tag !== null).length,
  };
}

let hidden: SeededRun & { idem: string };
let gap: SeededRun;
let hiddenRef: DecisionRef;
let gapRef: DecisionRef;
let before: Array<{ id: string; signature: string }>;

beforeAll(async () => {
  config = configFor();
  tmp = mkdtempSync(join(tmpdir(), 'pactra-m28-'));
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin, { upTo: '027' });
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  // Today's seed code reads byte_size (032): a test-only copy of that column while writing at 027.
  await addPre032ByteSize(admin);
  await createIdentity(admin, config, 'agent-seed', 'agent', tokenHash(AGENT_TOKEN));
  await createIdentity(admin, config, 'appr-a', 'approver', tokenHash(APPROVER_TOKEN));

  // Two genuine decisions made at 027. This code's receipt write needs 028, so both commit with
  // receipt_write_failed; the receipt a 027 gateway would have stored is added below.
  hidden = await seedProposal(app, config);
  await decide(app, config, hidden, 'approve', ['appr-a']);
  gap = await seedProposal(app, config);
  await decide(app, config, gap, 'approve', ['appr-a']);
  hiddenRef = await decisionRef(hidden);
  gapRef = await decisionRef(gap);

  // At 027 the login could choose ids. Finding A: 1001 junk rows with lower ids, then the genuine
  // receipt (as a 027 gateway stored it: no tag), then more junk.
  const genuine = signReceipt(await provenReceipt(hidden), config.receiptSigningKeys!);
  await app.query(
    `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id)
     OVERRIDING SYSTEM VALUE SELECT -g, $1, 'approved', $2::jsonb, 'junk', 'rk1' FROM generate_series(1, 1001) g`,
    [hidden.correlationId, junkJson(hiddenRef)]);
  await admin.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id) VALUES ($1, 'approved', $2::jsonb, $3, 'rk1')`,
    [hidden.correlationId, JSON.stringify(genuine.receipt), genuine.signature]);
  await app.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id)
     SELECT $1, 'approved', $2::jsonb, 'junk', 'rk1' FROM generate_series(1, 300) g`,
    [hidden.correlationId, junkJson(hiddenRef)]);
  // Finding B: the next 500 ids and the top of the range. The gap decision has only junk.
  await app.query(
    `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id)
     OVERRIDING SYSTEM VALUE
     SELECT m + g, $1, 'approved', $2::jsonb, 'junk', 'rk1' FROM (SELECT max(id) AS m FROM approval_receipts) x, generate_series(1, 500) g`,
    [gap.correlationId, junkJson(gapRef)]);
  await app.query(
    `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id)
     OVERRIDING SYSTEM VALUE VALUES (9223372036854775807, $1, 'approved', $2::jsonb, 'junk', 'rk1')`,
    [gap.correlationId, junkJson(gapRef)]);
  // A catalog and an execution claim from before 028.
  await admin.query(`INSERT INTO tool_catalogs (version, content) VALUES ('v-legacy', '{"tools": []}'::jsonb)`);
  await insertRawEvent(admin, { runId: gap.id, type: 'execution_claimed', actor: 'system', tool: 'create_pull_request',
    payloadHash: gap.hash, metadata: { correlation_id: gap.correlationId } });

  const { rows } = await admin.query<{ id: string; signature: string }>('SELECT id, signature FROM approval_receipts ORDER BY id');
  before = rows;
  // Removed before the real upgrade: from here the database is the 027 schema with 027's data.
  await dropPre032ByteSize(admin);
  // A gateway with this change refuses to start on the old schema.
  await expect(startGateway('m28-old', gatewayEnv())).rejects.toThrow(/exited during start \(1\).*migration 028/);
  await applyMigration(admin, '028');
  // The tests below run today's code at 028 (before 029-032): the test-only column again, removed
  // before the last test applies 029-032.
  await addPre032ByteSize(admin);
});

beforeEach(() => resetRepairMemory_TEST_ONLY());

afterAll(async () => {
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

it('renumbers receipt ids 1..N in their old order, fixes the cutoff at N, and continues the sequence at N+1', async () => {
  const { rows } = await admin.query<{ id: string; signature: string }>('SELECT id, signature FROM approval_receipts ORDER BY id');
  expect(rows.map(r => r.signature)).toEqual(before.map(r => r.signature));
  expect(rows.map(r => Number(r.id))).toEqual(before.map((_, i) => i + 1));
  const { rows: cut } = await admin.query<{ last_untagged_id: string }>('SELECT last_untagged_id FROM receipt_legacy_cutoff WHERE id = 1');
  expect(Number(cut[0]!.last_untagged_id)).toBe(before.length);

  // A new genuine decision stores its receipt (no collision), tagged, at N+1.
  const fresh = await seedProposal(app, config);
  await decide(app, config, fresh, 'approve', ['appr-a']);
  const d = await decisionRef(fresh);
  expect(await rowsFor(d)).toEqual({ rows: 1, valid: 1, tagged: 1 });
  const { rows: id } = await admin.query<{ id: string; slot_tag: string }>('SELECT id, slot_tag FROM approval_receipts WHERE decision_seq_no = $1', [d.seqNo]);
  expect(Number(id[0]!.id)).toBe(before.length + 1);
  expect(id[0]!.slot_tag).toBe(receiptSlotTag(config.auditHmacKeys, d));
});

it('repair stores one receipt in the slot of a decision with only junk; later passes and a direct insert add none', async () => {
  expect((await findReceipt(admin, receiptKeysOf(config), gapRef)).kind).toBe('invalid');
  const passes = [];
  for (let i = 0; i < 4; i++) {
    resetRepairMemory_TEST_ONLY();
    passes.push((await repairMissingReceipts(admin, repairContext(config), 100, { minAgeSeconds: 0 })).stored);
  }
  expect(passes).toEqual([1, 0, 0, 0]);
  expect(await rowsFor(gapRef)).toMatchObject({ valid: 1, tagged: 1 });
  expect((await findReceipt(admin, receiptKeysOf(config), gapRef)).kind).toBe('valid');

  // Even past the advisory lock and lookup: the slot holds one row.
  const again = signReceipt(await provenReceipt(gap), config.receiptSigningKeys!);
  expect(await insertReceipt(admin, again, receiptKeysOf(config), gapRef)).toBe(false);
  const { rows: slot } = await admin.query<{ receipt_json: ApprovalReceipt; signature: string; slot_tag: string }>(
    'SELECT receipt_json, signature, slot_tag FROM approval_receipts WHERE decision_seq_no = $1 AND slot_tag IS NOT NULL', [gapRef.seqNo]);
  // The login copying the row (tag and all) into the slot: refused.
  await expect(app.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id, slot_tag) VALUES ($1, 'approved', $2::jsonb, $3, 'rk1', $4)`,
    [gap.correlationId, JSON.stringify(slot[0]!.receipt_json), slot[0]!.signature, slot[0]!.slot_tag])).rejects.toMatchObject({ code: '23505' });
  expect(await rowsFor(gapRef)).toMatchObject({ valid: 1, tagged: 1 });
});

it('finds the genuine legacy receipt behind 1001 lower-id junk rows (no row cap)', async () => {
  const found = await findReceipt(admin, receiptKeysOf(config), hiddenRef);
  expect(found.kind).toBe('valid');
  // Repair sees it, so stores nothing, however often it runs.
  for (let i = 0; i < 3; i++) {
    resetRepairMemory_TEST_ONLY();
    await repairMissingReceipts(admin, repairContext(config), 100, { minAgeSeconds: 0 });
  }
  expect(await rowsFor(hiddenRef)).toMatchObject({ valid: 1, tagged: 0 });
});

it('untagged rows inserted after 028 are never searched, not even one that verifies', async () => {
  const run = await seedProposal(app, config);
  await decide(app, config, run, 'approve', ['appr-a']);
  const d = await decisionRef(run);
  await admin.query('BEGIN; SET LOCAL session_replication_role = replica; DELETE FROM approval_receipts WHERE decision_seq_no = ' + d.seqNo + '; COMMIT;');
  // A correctly signed receipt for this decision (signed here, standing in for one copied from
  // elsewhere), inserted by the login without a tag: outside the slot and after the cutoff.
  const signed = signReceipt(await provenReceipt(run), config.receiptSigningKeys!);
  await app.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id) VALUES ($1, 'approved', $2::jsonb, $3, 'rk1')`,
    [run.correlationId, JSON.stringify(signed.receipt), signed.signature]);
  expect(await findReceipt(admin, receiptKeysOf(config), d)).toEqual({ kind: 'invalid', rows: 1 });
});

it('the login can\'t choose ids, created_at, use the sequence, or write the cutoff', async () => {
  const d = hiddenRef;
  await expect(app.query(
    `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id) OVERRIDING SYSTEM VALUE VALUES (-5, $1, 'approved', $2::jsonb, 'j', 'rk1')`,
    [d.correlationId, junkJson(d)])).rejects.toThrow(/permission denied/);
  await expect(app.query(
    `INSERT INTO approval_receipts (created_at, correlation_id, decision, receipt_json, signature, key_id) VALUES ('2000-01-01', $1, 'approved', $2::jsonb, 'j', 'rk1')`,
    [d.correlationId, junkJson(d)])).rejects.toThrow(/permission denied/);
  for (const sql of [`SELECT nextval('approval_receipts_id_seq')`, `SELECT setval('approval_receipts_id_seq', 1)`,
    'UPDATE receipt_legacy_cutoff SET last_untagged_id = 1000000', 'INSERT INTO receipt_legacy_cutoff VALUES (2, 1)', 'DELETE FROM receipt_legacy_cutoff']) {
    await expect(app.query(sql)).rejects.toThrow(/permission denied/);
  }
  expect((await app.query('SELECT last_untagged_id FROM receipt_legacy_cutoff')).rowCount).toBe(1);
  // A tag that isn't 64 hex characters: refused.
  await expect(app.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id, slot_tag) VALUES ($1, 'approved', $2::jsonb, 'j', 'rk1', 'x')`,
    [d.correlationId, junkJson(d)])).rejects.toThrow(/check constraint/);
});

it('action_runs: runs from before keep their keys as legacy; no new row is legacy, and the tag is immutable', async () => {
  const { rows } = await admin.query<{ idem_tag: string }>('SELECT DISTINCT idem_tag FROM action_runs WHERE id = ANY($1)', [[hidden.id, gap.id]]);
  expect(rows).toEqual([{ idem_tag: 'legacy' }]);
  const insert = (tag: string | null) => app.query(
    `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at, idem_tag)
     VALUES ($1, $2, 'create_pull_request', 'write', 'agent-seed', $3, 'proposed', 2, clock_timestamp() + interval '1 hour', $4)`,
    [`k-${randomUUID()}`, randomUUID(), 'c'.repeat(64), tag]);
  await expect(insert('legacy')).rejects.toThrow(/reserved for runs from before migration 028/);
  await expect(insert('nothex')).rejects.toThrow(/check constraint/);
  await insert(null);
  await expect(app.query(`UPDATE action_runs SET idem_tag = $2 WHERE id = $1`, [hidden.id, 'a'.repeat(64)])).rejects.toThrow(/immutable column/);
});

it('the gateway starts on the upgraded database: legacy receipt served, legacy key still idempotent, new keys too', async () => {
  // This gateway also needs 029 (the audit key registry; startGateway registers the ring's ids as the owner),
  // 030, 031 and 032 (size limits: byte_size added over the rows written before it).
  await dropPre032ByteSize(admin);
  await applyMigration(admin, '029');
  await applyMigration(admin, '030');
  await applyMigration(admin, '031');
  await applyMigration(admin, '032');
  const gw = await startGateway('m28-new', gatewayEnv());
  try {
    const call = async (method: string, path: string, token: string, body?: object) => {
      const res = await fetch(gw.base + path, {
        method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: await res.json() as Record<string, unknown> };
    };
    const r = await call('GET', `/approval/${hidden.correlationId}/receipt`, APPROVER_TOKEN);
    expect(r.status).toBe(200);

    // The key of a run from before 028: replayed, not a new run.
    const legacy = { idempotency_key: hidden.idem, tool_name: 'create_pull_request', payload: { owner: 'octo', repo: 'ok', title: hidden.idem } };
    const replay = await call('POST', '/actions', AGENT_TOKEN, legacy);
    expect(replay.status).toBe(200);
    expect(replay.json['correlation_id']).toBe(hidden.correlationId);

    const body = { idempotency_key: `m28-${randomUUID()}`, tool_name: 'create_pull_request', payload: { owner: 'octo', repo: 'ok', title: 't', body: 'b', head: 'feature', base: 'main' } };
    const first = await call('POST', '/actions', AGENT_TOKEN, body);
    expect(first).toMatchObject({ status: 202 });
    const second = await call('POST', '/actions', AGENT_TOKEN, body);
    expect([first.status, second.status]).toEqual([202, 200]);
    expect(second.json['correlation_id']).toBe(first.json['correlation_id']);
  } finally {
    await gw.stop('SIGTERM');
  }
  // Kept from before: the catalog row and the claim.
  expect((await admin.query(`SELECT 1 FROM tool_catalogs WHERE version = 'v-legacy'`)).rowCount).toBe(1);
  expect((await admin.query(`SELECT 1 FROM audit_events WHERE action_run_id = $1 AND event_type = 'execution_claimed'`, [gap.id])).rowCount).toBe(1);
});
