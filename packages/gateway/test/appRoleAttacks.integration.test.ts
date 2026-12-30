/**
 * Black-box: what the agentgate_app database login alone can make the gateway do.
 *
 * Threat model: the attacker has the gateway's own database login
 * (agentgate_app) and nothing else: no audit HMAC key, no payload key, no
 * receipt key, no agent or approver token. Every attack step below runs as
 * that role. Proposals and approvals that are part of the setup go through the
 * API with the real tokens, as an agent and an approver would.
 *
 * The gateway processes are the BUILT server (dist/server.js, or
 * PACTRA_SERVER_JS to run the same file against an older build), with their
 * executors on and GitHub replaced by test/fixtures/fetchStub.cjs, which
 * records every call (the run's idempotency key is the PR title).
 *
 * Executor (hole 1): a run the chain doesn't prove was authorised, for this
 * exact run, is never sent to the connector, and a run is sent at most once.
 * Neighbours: junk rows next to a genuine approval raise an alert but don't
 * stop it.
 */
import { createHmac, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { DIST_DIR, startGateway, waitFor, type GatewayProcess } from './helpers/gatewayProcess';
import { spawnSync } from 'node:child_process';
import { loadConfig, makeKeyRing, type GatewayConfig } from '../src/config';
import { runVerify } from '../src/cli/verify-chain';
import { createIdentity, insertRawEvent } from './helpers/receiptSeed';
import { adminSeed } from './helpers/adminSeed';
import { passwordsChecked, requirePasswordChecks } from './helpers/passwordAuth';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
let appPw = 'approle-app-pw-not-a-secret';
const AUDIT_KEY = 'approle-audit-key-that-is-32-chars!!';
const PEPPER = 'approle-token-pepper-that-is-32-chars';
const AGENT_TOKEN = 'approle-agent-token-not-a-secret-32c';
const APPROVER_A = 'approle-approver-a-token-not-secret-32';
const APPROVER_B = 'approle-approver-b-token-not-secret-32';
// A second agent, so the rotation cases stay under the per-agent escalation cap (10 per 5 minutes).
const AGENT_B_TOKEN = 'approle-agent-b-token-not-a-secret-32';

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let tmp = '';
let stubLog = '';
let catalogPath = '';
let gw: GatewayProcess;
/** False on a server that doesn't check passwords here (pg_hba.conf 'trust'): see helpers/passwordAuth. */
let checked = true;

const tokenHash = (t: string) => createHmac('sha256', PEPPER).update(t).digest();

function gatewayEnv(): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${appPw}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: catalogPath,
    IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER, TIER3_APPROVAL_QUORUM: '2',
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'a'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'approle-redaction-key-32-chars-min!!',
    EXECUTOR_ENABLED: 'true', GITHUB_TOKEN: 'ghp_approle_test_token_not_real', EXECUTOR_POLL_MS: '500',
    EXPIRY_SWEEP_INTERVAL_MS: '1000',
    FETCH_STUB_LOG: stubLog, FETCH_STUB_RECORD_TITLE: '1', FETCH_STUB_HOLD_DIR: tmp,
  };
}

// ── HTTP ─────────────────────────────────────────────────────────────────────
async function call(method: string, path: string, token: string, body?: object): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(gw.base + path, {
    method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json: Record<string, unknown> = {};
  try { json = await res.json() as Record<string, unknown>; } catch { /* not JSON */ }
  return { status: res.status, json };
}

async function proposePending(key: string, tool = 'create_pull_request', payload?: object, agentToken = AGENT_TOKEN): Promise<{ id: string; hash: string }> {
  const p = await call('POST', '/actions', agentToken, {
    idempotency_key: key, tool_name: tool,
    payload: payload ?? { owner: 'octo', repo: 'ok', title: key, body: 'b', head: 'feature', base: 'main' },
  });
  expect({ key, status: p.status }).toEqual({ key, status: 202 });
  const id = p.json['correlation_id'] as string;
  const d = await call('GET', `/approval/${id}/detail`, APPROVER_A);
  expect(d.status).toBe(200);
  return { id, hash: d.json['binding_hash'] as string };
}

const approve = (run: { id: string; hash: string }, token = APPROVER_A) =>
  call('POST', `/approval/${run.id}/approve`, token, { binding_hash: run.hash });

// ── Observations ─────────────────────────────────────────────────────────────
function githubCalls(match: (c: { title?: string; path: string }) => boolean): number {
  if (!existsSync(stubLog)) return 0;
  return readFileSync(stubLog, 'utf8').split('\n').filter(Boolean)
    .map(l => JSON.parse(l) as { host: string; title?: string; path: string })
    .filter(c => c.host === 'api.github.com' && match(c)).length;
}
const callsFor = (key: string) => githubCalls(c => c.title === key);

async function stateOf(id: string): Promise<string | undefined> {
  const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE correlation_id = $1', [id]);
  return rows[0]?.current_state;
}

async function lastReason(id: string): Promise<string | null> {
  const { rows } = await admin.query<{ reason: string | null }>(
    `SELECT ae.metadata->>'reason' AS reason FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
      WHERE ar.correlation_id = $1 AND ae.metadata ? 'to' ORDER BY ae.seq_no DESC LIMIT 1`, [id]);
  return rows[0]?.reason ?? null;
}

function logLines(): Array<Record<string, unknown>> {
  return gw.stdout().split('\n').filter(Boolean).flatMap(l => {
    try { return [JSON.parse(l) as Record<string, unknown>]; } catch { return []; }
  });
}

/** An attack step: the SQL error message if the database refused it, else null. */
async function attempt(sql: string, params: unknown[] = []): Promise<string | null> {
  try { await app.query(sql, params); return null; } catch (e) { return (e as Error).message; }
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
function holdCalls(): void { writeFileSync(join(tmp, 'hold'), ''); }
function releaseCalls(): void { writeFileSync(join(tmp, 'release'), ''); }
function clearHold(): void {
  for (const f of readdirSync(tmp)) if (f === 'hold' || f === 'release' || f.startsWith('held-')) rmSync(join(tmp, f));
}
const held = () => readdirSync(tmp).some(f => f.startsWith('held-'));

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${appPw}'`);
  checked = await passwordsChecked(DB_URL, 'agentgate_app');
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${appPw}@${u.host}${u.pathname}`, max: 4 });

  tmp = mkdtempSync(join(tmpdir(), 'pactra-approle-'));
  stubLog = join(tmp, 'calls.jsonl');
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));

  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'a'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'approle-redaction-key-32-chars-min!!', EXECUTOR_ENABLED: 'false', TIER3_APPROVAL_QUORUM: '2',
  });
  for (const k of ['AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN', 'RECEIPT_SIGNING_KEYS', 'RECEIPT_SIGNING_ACTIVE_KEY_ID']) delete process.env[k];
  try { config = loadConfig(); } finally { process.env = saved; }

  await createIdentity(admin, config, 'approle-agent', 'agent', tokenHash(AGENT_TOKEN));
  await createIdentity(admin, config, 'appr-a', 'approver', tokenHash(APPROVER_A));
  await createIdentity(admin, config, 'appr-b', 'approver', tokenHash(APPROVER_B));
  await createIdentity(admin, config, 'approle-agent-b', 'agent', tokenHash(AGENT_B_TOKEN));

  gw = await startGateway('A', gatewayEnv());
});

afterEach(() => clearHold());

afterAll(async () => {
  await gw?.stop('SIGKILL');
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('hole 1: the executor acts only on runs the audit chain proves', () => {
  it('a pending run set to approved with UPDATE is never executed; it ends failed / AUDIT_PROOF_FAILED with a security error', async () => {
    const run = await proposePending('forged-approval');
    expect(await attempt(
      `UPDATE action_runs SET current_state = 'approved', approved_by = 'appr-a', updated_at = clock_timestamp() WHERE correlation_id = $1`,
      [run.id])).toBeNull(); // the table allows it: only the chain can tell

    await waitFor('the forged run to leave approved', async () => (await stateOf(run.id)) !== 'approved', 15_000);
    await sleep(1_000);
    expect(callsFor('forged-approval')).toBe(0);
    expect(await stateOf(run.id)).toBe('failed');
    expect(await lastReason(run.id)).toBe('AUDIT_PROOF_FAILED');
    const alert = logLines().find(l => l['step'] === 'executor_proof_refused' && l['correlationId'] === run.id);
    expect(alert).toMatchObject({ level: 50, security: true, check: expect.any(String) });
  });

  it('clearing execution_claimed_at mid-call does not get the run executed a second time', async () => {
    holdCalls();
    const run = await proposePending('claim-reset');
    expect((await approve(run)).status).toBe(200);
    await waitFor('the GitHub call to be in flight', held, 15_000);

    const refused = await attempt('UPDATE action_runs SET execution_claimed_at = NULL WHERE correlation_id = $1', [run.id]);
    await sleep(2_500); // several executor polls
    releaseCalls();
    await waitFor('the run to be executed', async () => (await stateOf(run.id)) === 'executed', 15_000);
    await sleep(1_500);

    expect(callsFor('claim-reset')).toBe(1);
    expect(refused).toMatch(/execution_claimed_at/); // and the database refuses the reset itself
  });

  it('a fake quorum_votes row does not count: one real approval of a quorum-2 run is never executed', async () => {
    const run = await proposePending('fake-vote', 'close_issue', { owner: 'octo', repo: 'ok', number: 4242 });
    const { rows } = await admin.query<{ id: string; payload_hash: string }>('SELECT id, payload_hash FROM action_runs WHERE correlation_id = $1', [run.id]);
    expect(await attempt('INSERT INTO quorum_votes (action_run_id, approver_id, payload_hash) VALUES ($1, $2, $3)',
      [rows[0]!.id, 'appr-ghost', rows[0]!.payload_hash])).toBeNull();

    await approve(run, APPROVER_A);
    await sleep(4_000); // several executor polls
    expect(githubCalls(c => c.path.endsWith('/issues/4242'))).toBe(0);
    const state = await stateOf(run.id);
    expect(['pending_approval', 'failed']).toContain(state);
    if (state === 'failed') expect(await lastReason(run.id)).toBe('AUDIT_PROOF_FAILED');
  });

  it('a pending run copied, purged and re-inserted as auto-allowed (proposed → executing) is never executed', async () => {
    const run = await proposePending('resurrect-auto');
    const { rows } = await app.query<Record<string, unknown>>('SELECT * FROM action_runs WHERE correlation_id = $1', [run.id]);
    const r = rows[0]!;
    const steps: Record<string, string | null> = {};
    steps['fail+short retention'] = await attempt(
      `UPDATE action_runs SET current_state = 'failed', retention_delete_at = clock_timestamp() + interval '1 second' WHERE id = $1`, [r['id']]);
    await sleep(1_200);
    steps['delete'] = await attempt('DELETE FROM action_runs WHERE id = $1', [r['id']]);
    steps['re-insert'] = await attempt(
      `INSERT INTO action_runs (id, idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash,
         payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, quorum_threshold)
       VALUES ($1, $2, gen_random_uuid()::text, $3, $4, $5, $6, $7, $8, 'proposed', $9, $10, $11, $12)`,
      [r['id'], r['idempotency_key'], r['tool_name'], r['action_class'], r['actor_id'], r['payload_hash'],
        r['payload_encrypted'], r['payload_key_id'], r['risk_tier'], r['ttl_expires_at'], r['catalog_version'], r['quorum_threshold']]);
    steps['proposed → executing'] = await attempt(
      `UPDATE action_runs SET current_state = 'executing' WHERE id = $1 AND current_state = 'proposed'`, [r['id']]);

    await sleep(4_000);
    expect(callsFor('resurrect-auto')).toBe(0);
    // The first step is already refused: a retention date shorter than the minimum.
    expect(steps['fail+short retention']).toMatch(/retention/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('junk next to a genuine approval: alert, never refusal', () => {
  /** Keeps the executor off one tool (a tripped breaker row, no chain event) until released. Proposals for it are blocked meanwhile. */
  async function pauseTool(tool: string): Promise<() => Promise<void>> {
    await admin.query(
      `INSERT INTO circuit_breaker (tool_name, error_count, tripped, tripped_at, reset_at)
       VALUES ($1, 0, true, clock_timestamp(), clock_timestamp() + interval '1 hour')
       ON CONFLICT (tool_name) DO UPDATE SET tripped = true, reset_at = EXCLUDED.reset_at`, [tool]);
    return async () => { await admin.query('UPDATE circuit_breaker SET tripped = false, reset_at = NULL WHERE tool_name = $1', [tool]); };
  }

  it('junk rows right before and right after the approval event: executed exactly once; alert logged; verify-chain reports the junk', async () => {
    const run = await proposePending('junk-neighbours');
    const resume = await pauseTool('create_pull_request');
    const junk = { runId: '00000000-0000-4000-8000-000000000000', type: 'detail_viewed', actor: 'x', tool: 'x', payloadHash: '0'.repeat(64), metadata: { correlation_id: 'x' } };
    const before = await insertRawEvent(app, junk);
    expect((await approve(run)).status).toBe(200);
    const { rows: ev } = await admin.query<{ seq_no: string }>(
      `SELECT ae.seq_no FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
        WHERE ar.correlation_id = $1 AND ae.event_type = 'approved'`, [run.id]);
    const approvalSeq = Number(ev[0]!.seq_no);
    expect(approvalSeq).toBe(before + 1);
    const after = await insertRawEvent(app, junk);
    expect(after).toBe(approvalSeq + 1);

    await resume();
    await waitFor('the run to be executed', async () => (await stateOf(run.id)) === 'executed', 15_000);
    await sleep(1_500);
    expect(callsFor('junk-neighbours')).toBe(1);
    const alerts = logLines().filter(l => l['step'] === 'audit_neighbour_invalid');
    expect(alerts.map(a => a['seqNo'])).toEqual(expect.arrayContaining([before, after]));
    for (const a of alerts) expect(a).toMatchObject({ level: 50, security: true });

    const u = new URL(DB_URL);
    const v = await runVerify({ databaseUrl: `postgres://postgres:postgres@${u.host}${u.pathname}`, keyRing: makeKeyRing(AUDIT_KEY, 'k1'), batch: 500, headFile: null });
    expect(v.exitCode).toBe(1);
    expect(v.output).toContain(`"brokenAtSeq":${before}`);
  });

  it('tampering with the chain head before the approval is refused (migration 026); the run is executed exactly once', async () => {
    const run = await proposePending('head-tampered');
    const resume = await pauseTool('create_pull_request');
    expect(await attempt(`UPDATE audit_chain_head SET event_hash = $1 WHERE id = 1`, ['e'.repeat(64)])).toMatch(/permission denied/);
    expect((await approve(run)).status).toBe(200);
    await resume();
    await waitFor('the run to be executed', async () => (await stateOf(run.id)) === 'executed', 15_000);
    await sleep(1_500);
    expect(callsFor('head-tampered')).toBe(1);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('poison rows at the chain head', () => {
  /** app: a junk row at head + 1 with the given created_at (the database moves the head, if it accepts the row). */
  const junkRow = (createdAt: string) => `
    INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
      payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
    SELECT h.seq_no + 1, NULL, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb,
           h.event_hash, repeat('f', 64), 'k1', ${createdAt}, 1 FROM audit_chain_head h WHERE h.id = 1`;

  /** owner, past every trigger: a junk row at head + 1 with the given created_at, and the head moved to it. */
  const junkAtHead = (createdAt: string) => `
    WITH h AS (SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE),
         ins AS (
           INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
             payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
           SELECT h.seq_no + 1, NULL, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb,
                  h.event_hash, repeat('f', 64), 'k1', ${createdAt}, 1 FROM h
           RETURNING seq_no)
    UPDATE audit_chain_head SET seq_no = (SELECT seq_no FROM ins), event_hash = repeat('f', 64) WHERE id = 1`;

  async function dbNowMs(): Promise<number> {
    const { rows } = await admin.query<{ now: Date }>('SELECT clock_timestamp() AS now');
    return rows[0]!.now.getTime();
  }

  it('created_at = infinity: refused for the app role; one already stored (owner) stops nothing: genuine runs execute once', async () => {
    expect(await attempt(junkRow(`'infinity'::timestamptz`))).toMatch(/audit_events: created_at/);
    await adminSeed(admin, junkAtHead(`'infinity'::timestamptz`));
    for (const key of ['after-infinity-1', 'after-infinity-2']) {
      const run = await proposePending(key);
      expect((await approve(run)).status).toBe(200);
      await waitFor(`${key} to be executed`, async () => (await stateOf(run.id)) === 'executed', 15_000);
      expect(callsFor(key)).toBe(1);
    }
  });

  it('created_at + 4 minutes: refused for the app role; one already stored lends no time: the approval is stamped with DB time', async () => {
    expect(await attempt(junkRow(`clock_timestamp() + interval '4 minutes'`))).toMatch(/audit_events: created_at/);
    await adminSeed(admin, junkAtHead(`clock_timestamp() + interval '4 minutes'`));
    const run = await proposePending('after-future-head');
    const before = await dbNowMs();
    expect((await approve(run)).status).toBe(200);
    const after = await dbNowMs();
    const { rows } = await admin.query<{ t: Date }>(
      `SELECT ae.created_at AS t FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
        WHERE ar.correlation_id = $1 AND ae.event_type = 'approved'`, [run.id]);
    expect(rows[0]!.t.getTime()).toBeGreaterThanOrEqual(before - 5);
    expect(rows[0]!.t.getTime()).toBeLessThanOrEqual(after + 5);
    await waitFor('the run to be executed', async () => (await stateOf(run.id)) === 'executed', 15_000);
    expect(callsFor('after-future-head')).toBe(1);
    expect(logLines().some(l => l['step'] === 'audit_head_time_unverified' && l['security'] === true)).toBe(true);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('lasting damage: nothing the app role does to the chain or its own login halts the gateway after rotation', () => {
  /** Incident response: rotate the app password, end every app session, restart the gateway with the new one. */
  async function rotate(): Promise<void> {
    await gw.stop('SIGKILL');
    await app.end().catch(() => undefined);
    appPw = `approle-rotated-${randomUUID()}`;
    await admin.query(`ALTER ROLE agentgate_app PASSWORD '${appPw}'`);
    await admin.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'agentgate_app' AND pid <> pg_backend_pid()`);
    const u = new URL(DB_URL);
    app = new Pool({ connectionString: `postgres://agentgate_app:${appPw}@${u.host}${u.pathname}`, max: 4 });
    gw = await startGateway('A', gatewayEnv());
  }

  // Role settings are cluster-wide: each case starts from migration 007's (no case leaks into the next).
  afterEach(async () => {
    await admin.query('ALTER ROLE agentgate_app RESET ALL');
    await admin.query(`ALTER ROLE agentgate_app SET statement_timeout = '5s'`);
    await admin.query(`ALTER ROLE agentgate_app SET lock_timeout = '3s'`);
  });

  const insertAt = (offset: number) => `
    INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
      payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
    SELECT h.seq_no + ${offset}, NULL, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb,
           h.event_hash, repeat('f', 64), 'k1', clock_timestamp(), 1 FROM audit_chain_head h WHERE h.id = 1`;

  it.each([
    ['INSERT at head + 1 without touching the head', 'plus-1', insertAt(1), null],
    ['INSERT at head + 5', 'plus-5', insertAt(5), /audit_events: append/],
    ['UPDATE audit_chain_head SET seq_no = 1', 'rewind', 'UPDATE audit_chain_head SET seq_no = 1 WHERE id = 1', /permission denied/],
    // Session defaults the login stores on itself (the gateway puts them right at startup).
    ['ALTER ROLE agentgate_app SET default_transaction_read_only = on', 'read-only', 'ALTER ROLE agentgate_app SET default_transaction_read_only = on', null],
    ['ALTER ROLE agentgate_app SET statement_timeout = 0', 'no-timeout', 'ALTER ROLE agentgate_app SET statement_timeout = 0', null],
    ['ALTER ROLE agentgate_app SET statement_timeout = 1ms', 'tiny-timeout', `ALTER ROLE agentgate_app SET statement_timeout = '1ms'`, null],
    ['ALTER ROLE agentgate_app SET role = gateway_role', 'role', `ALTER ROLE agentgate_app SET role = 'gateway_role'`, null],
    // These two act before any query runs on a session: the clean-up session must override them.
    ['ALTER ROLE agentgate_app SET local_preload_libraries = nope', 'preload', `ALTER ROLE agentgate_app SET local_preload_libraries = 'nope'`, null],
    ['ALTER ROLE agentgate_app SET idle_session_timeout = 1ms', 'idle', `ALTER ROLE agentgate_app SET idle_session_timeout = '1ms'`, null],
  ])('%s, then password rotation: proposals, approvals and execution continue', async (_n, key, sql, refused) => {
    const err = await attempt(sql);
    if (refused) expect(err).toMatch(refused);
    await rotate();
    const run = await proposePending(`append-${key}`, 'create_pull_request', undefined, AGENT_B_TOKEN);
    expect((await approve(run)).status).toBe(200);
    await waitFor(`append-${key} to be executed`, async () => (await stateOf(run.id)) === 'executed', 15_000);
    expect(callsFor(`append-${key}`)).toBe(1);
    if (sql.startsWith('ALTER ROLE')) {
      expect(logLines().some(l => l['step'] === 'db_role_settings_reset' && l['security'] === true)).toBe(true);
    }
  });
});

describe('the owner-run rotation command (rotate-app-login) is the recovery', () => {
  const ROTATE_JS = join(DIST_DIR, 'cli', 'rotate-app-login.js');
  const appUrlWith = (pw: string) => { const u = new URL(DB_URL); return `postgres://agentgate_app:${pw}@${u.host}${u.pathname}`; };

  function runRotate(newPw: string): { status: number | null; stdout: string; stderr: string } {
    const r = spawnSync(process.execPath, [ROTATE_JS], {
      env: { PATH: process.env['PATH'], DATABASE_ADMIN_URL: DB_URL, DATABASE_URL: appUrlWith(newPw) },
      encoding: 'utf8', timeout: 60_000,
    });
    return { status: r.status, stdout: r.stdout, stderr: r.stderr };
  }

  async function stored(): Promise<string[]> {
    const { rows } = await admin.query<{ e: string }>(`
      SELECT coalesce(d.datname, '*') || ':' || unnest(s.setconfig) AS e
        FROM pg_db_role_setting s LEFT JOIN pg_database d ON d.oid = s.setdatabase
       WHERE s.setrole = 'agentgate_app'::regrole`);
    return rows.map(r => r.e).sort();
  }

  afterEach(async () => {
    await admin.query('ALTER ROLE agentgate_app RESET ALL');
    for (const { datname } of (await admin.query<{ datname: string }>(
      `SELECT d.datname FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE s.setrole = 'agentgate_app'::regrole`)).rows) {
      await admin.query(`ALTER ROLE agentgate_app IN DATABASE "${datname}" RESET ALL`);
    }
    await admin.query(`ALTER ROLE agentgate_app SET statement_timeout = '5s'`);
    await admin.query(`ALTER ROLE agentgate_app SET lock_timeout = '3s'`);
  });

  it('settings stored in every database, an attacker session still open: one command clears them, ends the session and rotates the password', async () => {
    const dbName = new URL(DB_URL).pathname.slice(1);
    // The attacker keeps one session open and stores defaults here and in another database.
    const attacker = await app.connect();
    attacker.on('error', () => undefined);
    for (const sql of [
      `ALTER ROLE agentgate_app SET local_preload_libraries = 'nope'`,
      `ALTER ROLE agentgate_app SET idle_session_timeout = '1ms'`,
      `ALTER ROLE agentgate_app SET exit_on_error = on`,
      `ALTER ROLE agentgate_app SET statement_timeout = 0`,
      `ALTER ROLE agentgate_app IN DATABASE postgres SET search_path = nowhere`,
      `ALTER ROLE agentgate_app IN DATABASE "${dbName}" SET default_transaction_read_only = on`,
    ]) await attacker.query(sql);
    await gw.stop('SIGKILL');

    const oldPw = appPw;
    appPw = `approle-rotated-${randomUUID()}`;
    const r = runRotate(appPw);
    expect({ status: r.status, stderr: r.stderr }).toEqual({ status: 0, stderr: '' });
    expect(r.stdout).not.toContain(appPw);
    const out = JSON.parse(r.stdout) as Record<string, unknown>;
    expect(out).toMatchObject({ role: 'agentgate_app', password_changed: true, timeouts: { statement_timeout: '5s', lock_timeout: '3s' } });
    expect(out['sessions_ended']).toEqual(expect.any(Number));
    expect((out['sessions_ended'] as number)).toBeGreaterThanOrEqual(1);
    expect((out['settings_removed'] as string[]).sort()).toEqual([
      `${dbName}:default_transaction_read_only`, '*:exit_on_error', '*:idle_session_timeout',
      '*:local_preload_libraries', 'postgres:search_path',
    ].sort());

    // Every database: only migration 007's timeouts are left.
    expect(await stored()).toEqual(['*:lock_timeout=3s', '*:statement_timeout=5s']);
    // The attacker's session is gone, and the old password no longer works.
    await expect(attacker.query('SELECT 1')).rejects.toThrow();
    attacker.release(true);
    requirePasswordChecks(checked, DB_URL, 'agentgate_app');
    const old = new Pool({ connectionString: appUrlWith(oldPw), max: 1 });
    await expect(old.query('SELECT 1')).rejects.toThrow(/password authentication failed/);
    await old.end();
    await app.end().catch(() => undefined);
    app = new Pool({ connectionString: appUrlWith(appPw), max: 4 });

    // The gateway starts with nothing left for its own clean-up to do, and works.
    gw = await startGateway('A', gatewayEnv());
    expect(logLines().some(l => l['step'] === 'db_role_settings_reset')).toBe(false);
    const run = await proposePending('rotate-cmd', 'create_pull_request', undefined, AGENT_B_TOKEN);
    expect((await approve(run)).status).toBe(200);
    await waitFor('rotate-cmd to be executed', async () => (await stateOf(run.id)) === 'executed', 15_000);
    expect(callsFor('rotate-cmd')).toBe(1);
  });
});
