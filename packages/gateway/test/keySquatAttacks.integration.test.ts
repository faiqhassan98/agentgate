/**
 * Black-box: keys the agentgate_app database login can choose or pre-occupy.
 *
 * Threat model as in appRoleAttacks / stage2Attacks: the attacker has the
 * gateway's own database login and no key or token. Every table that login can
 * INSERT into was listed (docs/operations.md, "Keys the login could
 * pre-occupy") and each database-generated or unique key in them is attacked
 * here, as the login, against the BUILT gateway:
 *
 *  - approval_receipts.id (identity): chosen with OVERRIDING SYSTEM VALUE, to
 *    hide a genuine receipt behind 1001 lower ids (finding A) or to take the ids
 *    the next genuine receipts will get (finding B);
 *  - action_runs (actor_id, idempotency_key): an agent's next key;
 *  - audit_events' one-claim-per-run index: a genuine approved run's claim;
 *  - tool_catalogs.version: the catalog the gateway is about to record;
 *  - circuit_breaker, rate_cap, quorum_votes keys: taken before the gateway's
 *    own write (upserts / ignored: shown here or in stage2Attacks A3);
 *  - the one sequence (approval_receipts_id_seq): no privilege to use or move it.
 *
 * MUST PREVENT: damage that outlasts password rotation. Each case says what
 * 7986c58 did.
 */
import { createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { startGateway, waitFor, type GatewayProcess } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { verifyReceiptSig } from '../src/receipt/signer';
import type { ApprovalReceipt } from '../src/receipt/types';
import { CATALOG_VERSION, createIdentity, decide, dropReceipt, insertRawEvent, seedProposal, type SeededRun } from './helpers/receiptSeed';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'squat-app-pw-not-a-secret';
const AUDIT_KEY = 'squat-audit-key-that-is-32-chars-ok!';
const PEPPER = 'squat-token-pepper-that-is-32-chars!';
const REDACTION = 'squat-redaction-key-32-chars-minimum';
const PAYLOAD = `k1:${'9'.repeat(64)}`;
const AGENT_TOKEN = 'squat-agent-token-not-a-secret-32ch';
const APPROVER_A = 'squat-approver-a-token-not-secret-32';
const AGENT = 'squat-agent';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const PUB = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });

let admin: Pool;
let app: Pool;
let signing: GatewayConfig;
let tmp = '';
let catalogPath = '';
let stubLog = '';
let gw: GatewayProcess;
const extra: GatewayProcess[] = [];

const tokenHash = (t: string) => createHmac('sha256', PEPPER).update(t).digest();

function configFor(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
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

function gatewayEnv(over: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: catalogPath,
    IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER, TIER3_APPROVAL_QUORUM: '2',
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
    RECEIPT_SIGNING_KEYS: `rk1:${PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    EXECUTOR_ENABLED: 'false', GITHUB_TOKEN: 'ghp_squat_test_token_not_real', EXECUTOR_POLL_MS: '500',
    EXPIRY_SWEEP_INTERVAL_MS: '1000',
    FETCH_STUB_LOG: stubLog, FETCH_STUB_RECORD_TITLE: '1',
    ...over,
  };
}

async function call(g: GatewayProcess, method: string, path: string, token: string, body?: object): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(g.base + path, {
    method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json: Record<string, unknown> = {};
  try { json = await res.json() as Record<string, unknown>; } catch { /* not JSON */ }
  return { status: res.status, json };
}

const prPayload = (title: string) => ({ owner: 'octo', repo: 'ok', title, body: 'b', head: 'feature', base: 'main' });

async function proposePending(title: string = randomUUID()): Promise<{ id: string; runId: string; hash: string }> {
  const p = await call(gw, 'POST', '/actions', AGENT_TOKEN, { idempotency_key: randomUUID(), tool_name: 'create_pull_request', payload: prPayload(title) });
  expect(p.status).toBe(202);
  const id = p.json['correlation_id'] as string;
  const d = await call(gw, 'GET', `/approval/${id}/detail`, APPROVER_A);
  expect(d.status).toBe(200);
  const { rows } = await admin.query<{ id: string }>('SELECT id FROM action_runs WHERE correlation_id = $1', [id]);
  return { id, runId: rows[0]!.id, hash: d.json['binding_hash'] as string };
}

async function stateOf(id: string): Promise<string | undefined> {
  const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE correlation_id = $1', [id]);
  return rows[0]?.current_state;
}

/** An attack step: the SQL error message if the database refused it, else null. */
async function attempt(sql: string, params: unknown[] = []): Promise<string | null> {
  try { await app.query(sql, params); return null; } catch (e) { return (e as Error).message; }
}

async function decisionOf(runId: string): Promise<{ seq: number; hash: string }> {
  const { rows } = await admin.query<{ seq_no: string; event_hash: string }>(
    `SELECT seq_no, event_hash FROM audit_events WHERE action_run_id = $1 AND event_type IN ('approved', 'rejected') ORDER BY seq_no LIMIT 1`, [runId]);
  return { seq: Number(rows[0]!.seq_no), hash: rows[0]!.event_hash };
}

/** Rows that name the decision, and how many of them verify with the gateway's key. */
async function receiptCounts(correlationId: string): Promise<{ rows: number; valid: number }> {
  const { rows } = await admin.query<{ receipt_json: ApprovalReceipt; signature: string }>(
    'SELECT receipt_json, signature FROM approval_receipts WHERE correlation_id = $1', [correlationId]);
  return { rows: rows.length, valid: rows.filter(r => { try { return verifyReceiptSig(r.receipt_json, r.signature, PUB); } catch { return false; } }).length };
}

/** A junk receipt row for decision d of run correlationId, as the login can write it. */
const junkJson = (correlationId: string, d: { seq: number; hash: string }) =>
  JSON.stringify({ v: 1, correlation_id: correlationId, decision: 'approved', approver_id: 'appr-a', audit_seq_no: d.seq, audit_event_hash: d.hash, key_id: 'rk1' });

function logLines(g: GatewayProcess): Array<Record<string, unknown>> {
  return g.stdout().split('\n').filter(Boolean).flatMap(l => {
    try { return [JSON.parse(l) as Record<string, unknown>]; } catch { return []; }
  });
}

let hidden: SeededRun;
let genuineCatalog: { version: string; content: unknown };

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  signing = configFor();

  tmp = mkdtempSync(join(tmpdir(), 'pactra-squat-'));
  stubLog = join(tmp, 'calls.jsonl');
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));
  const loaded = loadCatalog(catalogPath);
  genuineCatalog = { version: loaded.version, content: loaded.content };

  await createIdentity(admin, signing, AGENT, 'agent', tokenHash(AGENT_TOKEN));
  await createIdentity(admin, signing, 'appr-a', 'approver', tokenHash(APPROVER_A));
  await createIdentity(admin, signing, 'agent-seed', 'agent');

  // key (setup): a genuine decision 30 minutes ago, with the receipt its transaction stored.
  hidden = await seedProposal(app, signing);
  await decide(app, signing, hidden, 'approve', ['appr-a']);
  expect(await receiptCounts(hidden.correlationId)).toEqual({ rows: 1, valid: 1 });

  // tool_catalogs: the login records a forged copy under the version the gateway is about to record.
  await attempt(`INSERT INTO tool_catalogs (version, content) VALUES ($1, '{"tools": [{"name": "forged"}]}'::jsonb)`, [genuineCatalog.version]);

  gw = await startGateway('SQ', gatewayEnv());
});

afterAll(async () => {
  await gw?.stop('SIGKILL');
  for (const g of extra) await g.stop('SIGKILL');
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('approval_receipts.id', () => {
  it('A: 1001 junk rows with lower ids don\'t hide a genuine receipt, and repair never adds rows for it', async () => {
    const d = await decisionOf(hidden.id);
    const err = await attempt(
      `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id)
       OVERRIDING SYSTEM VALUE
       SELECT -g, $1, 'approved', $2::jsonb, 'junk', 'rk1' FROM generate_series(1, 1001) g`,
      [hidden.correlationId, junkJson(hidden.correlationId, d)]);
    // The same rows without chosen ids (later ids than the genuine receipt).
    expect(await attempt(
      `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id)
       SELECT $1, 'approved', $2::jsonb, 'junk', 'rk1' FROM generate_series(1, 1001) g`,
      [hidden.correlationId, junkJson(hidden.correlationId, d)])).toBeNull();

    // Several sweeper passes (1 s apart): the decision is old enough for repair. Then two
    // fresh instances (repair memory is per process), each with a startup repair.
    await new Promise(r => setTimeout(r, 4_000));
    for (const name of ['SQ-R1', 'SQ-R2']) {
      const g = await startGateway(name, gatewayEnv());
      await new Promise(r => setTimeout(r, 1_500));
      await g.stop('SIGTERM');
    }
    expect((await receiptCounts(hidden.correlationId)).valid).toBe(1); // 7986c58: one more row per pass
    const res = await call(gw, 'GET', `/approval/${hidden.correlationId}/receipt`, APPROVER_A);
    expect(res.status).toBe(200); // 7986c58: 409 RECEIPT_INVALID
    const body = res.json as { receipt: ApprovalReceipt; signature: string };
    expect(verifyReceiptSig(body.receipt, body.signature, PUB)).toBe(true);
    expect(err).toMatch(/permission denied/); // 7986c58: accepted
  });

  it('A2: a decision whose only rows are junk is RECEIPT_INVALID, reported from a bounded query', async () => {
    const run = await proposePending();
    expect((await call(gw, 'POST', `/approval/${run.id}/approve`, APPROVER_A, { binding_hash: run.hash })).status).toBe(200);
    // The receipt is gone (owner only: rows are immutable) and the login fills the decision with junk,
    // tagged and untagged. The decision is too young for repair (RECEIPT_REPAIR_MIN_AGE_SECONDS).
    await dropReceipt(admin, run.id);
    const d = await decisionOf(run.runId);
    expect(await attempt(
      `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id, slot_tag)
       SELECT $1, 'approved', $2::jsonb, 'junk', 'rk1', CASE WHEN g % 2 = 0 THEN encode(sha256(g::text::bytea), 'hex') END
         FROM generate_series(1, 1001) g`,
      [run.id, junkJson(run.id, d)])).toBeNull();
    const res = await call(gw, 'GET', `/approval/${run.id}/receipt`, APPROVER_A);
    expect(res.status).toBe(409);
    expect(res.json['error']).toBe('RECEIPT_INVALID');
    const alert = logLines(gw).find(l => l['step'] === 'receipt_invalid' && l['correlationId'] === run.id);
    expect(alert).toMatchObject({ security: true });
    expect((alert!['receiptRowIds'] as unknown[]).length).toBe(10);
  });

  it('B: rows at the next 500 ids don\'t stop later decisions storing their receipts', async () => {
    const d = await decisionOf(hidden.id);
    const err = await attempt(
      `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id)
       OVERRIDING SYSTEM VALUE
       SELECT m + g, $1, 'approved', $2::jsonb, 'junk', 'rk1'
         FROM (SELECT COALESCE(max(id), 0) AS m FROM approval_receipts) x, generate_series(1, 500) g`,
      [hidden.correlationId, junkJson(hidden.correlationId, d)]);

    for (let i = 0; i < 3; i++) {
      const run = await proposePending();
      expect((await call(gw, 'POST', `/approval/${run.id}/approve`, APPROVER_A, { binding_hash: run.hash })).status).toBe(200);
      expect(await receiptCounts(run.id)).toEqual({ rows: 1, valid: 1 }); // 7986c58: 0 rows (primary key collision)
    }
    expect(err).toMatch(/permission denied/); // 7986c58: accepted
    expect(await attempt(
      `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id)
       VALUES (9223372036854775807, $1, 'approved', $2::jsonb, 'junk', 'rk1')`,
      [hidden.correlationId, junkJson(hidden.correlationId, d)])).toMatch(/permission denied|cannot insert/);
  });

  it('the login has no privilege on the id sequence, and can\'t set id or created_at', async () => {
    const { rows } = await admin.query<{ u: boolean; s: boolean; up: boolean }>(
      `SELECT has_sequence_privilege('agentgate_app', 'approval_receipts_id_seq', 'USAGE') AS u,
              has_sequence_privilege('agentgate_app', 'approval_receipts_id_seq', 'SELECT') AS s,
              has_sequence_privilege('agentgate_app', 'approval_receipts_id_seq', 'UPDATE') AS up`);
    expect(rows[0]).toEqual({ u: false, s: false, up: false });
    expect(await attempt(`SELECT setval('approval_receipts_id_seq', 1)`)).toMatch(/permission denied/);
    expect(await attempt(`SELECT nextval('approval_receipts_id_seq')`)).toMatch(/permission denied/);
    expect(await attempt(`ALTER SEQUENCE approval_receipts_id_seq RESTART WITH 1`)).toMatch(/must be owner|permission denied/);
    for (const col of ['id', 'created_at']) {
      const { rows: p } = await admin.query<{ ok: boolean }>(`SELECT has_column_privilege('agentgate_app', 'approval_receipts', $1, 'INSERT') AS ok`, [col]);
      expect({ col, insert: p[0]!.ok }).toEqual({ col, insert: false }); // 7986c58: true
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('other keys the login can pre-occupy', () => {
  it('action_runs (actor_id, idempotency_key): a row on an agent\'s next key doesn\'t take that key', async () => {
    const key = `squat-${randomUUID()}`;
    expect(await attempt(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at)
       VALUES ($1, $2, 'create_pull_request', 'write', $3, $4, 'proposed', 2, clock_timestamp() + interval '1 hour')`,
      [key, randomUUID(), AGENT, 'c'.repeat(64)])).toBeNull();
    const body = { idempotency_key: key, tool_name: 'create_pull_request', payload: prPayload(key) };
    const first = await call(gw, 'POST', '/actions', AGENT_TOKEN, body);
    expect(first.status).toBe(202); // 7986c58: 409 AUDIT_PROOF_FAILED for good
    const again = await call(gw, 'POST', '/actions', AGENT_TOKEN, body);
    expect(again.status).toBe(200);
    expect(again.json['correlation_id']).toBe(first.json['correlation_id']); // still idempotent
  });

  it('audit_events one claim per run: a junk claim on an approved run doesn\'t stop its genuine execution', async () => {
    const run = await proposePending('claim-squat');
    expect((await call(gw, 'POST', `/approval/${run.id}/approve`, APPROVER_A, { binding_hash: run.hash })).status).toBe(200);
    await insertRawEvent(app, { runId: run.runId, type: 'execution_claimed', actor: 'system', tool: 'create_pull_request',
      payloadHash: run.hash, metadata: { correlation_id: run.id }, createdAt: new Date() });

    // An instance with the executor on picks it up.
    const ex = await startGateway('SQ-EX', gatewayEnv({ EXECUTOR_ENABLED: 'true' }));
    extra.push(ex);
    await waitFor('the run to finish', async () => ['executed', 'failed'].includes((await stateOf(run.id)) ?? ''), 20_000);
    expect(await stateOf(run.id)).toBe('executed'); // 7986c58: failed (replay)
    const calls = existsSync(stubLog) ? readFileSync(stubLog, 'utf8').split('\n').filter(l => l.includes('"claim-squat"')).length : 0;
    expect(calls).toBe(1);
  });

  it('tool_catalogs.version: a forged copy stored first doesn\'t stop the genuine catalog being recorded', async () => {
    const { rows } = await admin.query<{ n: string }>(
      'SELECT count(*) AS n FROM tool_catalogs WHERE version = $1 AND content = $2::jsonb', [genuineCatalog.version, JSON.stringify(genuineCatalog.content)]);
    expect(Number(rows[0]!.n)).toBe(1); // 7986c58: 0 (only the forged copy)
    expect(logLines(gw).find(l => l['step'] === 'tool_catalog_mismatch')).toMatchObject({ level: 50, security: true });
    const { rows: p } = await admin.query<{ ok: boolean }>(`SELECT has_column_privilege('agentgate_app', 'tool_catalogs', 'created_at', 'INSERT') AS ok`);
    expect(p[0]!.ok).toBe(false); // can't backdate a copy
  });

  it('circuit_breaker and rate_cap keys taken first: the gateway\'s own upserts still work', async () => {
    expect(await attempt(`INSERT INTO circuit_breaker (tool_name, error_count, tripped) VALUES ('get_issue', 0, false)`)).toBeNull();
    // The current minute's key, taken first, is accepted; windows ahead of the clock are refused since migration 030.
    expect(await attempt(
      `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
       VALUES ($1, 'get_issue', date_trunc('minute', clock_timestamp()), 0)`, [AGENT])).toBeNull();
    expect(await attempt(
      `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
       SELECT $1, 'get_issue', date_trunc('minute', clock_timestamp()) + make_interval(mins => g), 0 FROM generate_series(1, 3) g`, [AGENT]))
      .toMatch(/window_start/);
    const r = await call(gw, 'POST', '/actions', AGENT_TOKEN, { idempotency_key: randomUUID(), tool_name: 'get_issue', payload: { owner: 'octo', repo: 'ok', number: 1 } });
    expect(r.status).toBe(200);
    // The values in those tables are bounded by migration 030 (test/breakerBounds.integration.test.ts).
  });
});
