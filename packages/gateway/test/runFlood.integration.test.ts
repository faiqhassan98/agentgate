/**
 * Black-box: junk run rows (and junk audit events) from the gateway's database
 * login, against the BUILT gateway.
 *
 * Finding B (1ddc867): the login inserts 500 rows dated 1970 with a 10-year TTL
 * and moves them to pending_approval. The genuine pending run lands on page 21
 * of GET /runs and page 1 holds no verified run; it lasts after password
 * rotation. Also here: the same flood against the executor and the sweeper,
 * and the security alert lines one read writes (finding C).
 *
 * Each case says what 1ddc867 did.
 */
import { createHmac, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { startGateway, waitFor, type GatewayProcess } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createIdentity } from './helpers/receiptSeed';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'flood-app-pw-not-a-secret';
const AUDIT_KEY = 'flood-audit-key-that-is-32-chars-ok!';
const PEPPER = 'flood-token-pepper-that-is-32-chars!';
const REDACTION = 'flood-redaction-key-32-chars-minimum';
const PAYLOAD = `k1:${'7'.repeat(64)}`;
const AGENT_TOKEN = 'flood-agent-token-not-a-secret-32ch';
const APPROVER_TOKEN = 'flood-approver-token-not-secret-32c';
const AGENT = 'flood-agent';

let admin: Pool;
let app: Pool;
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
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION, EXECUTOR_ENABLED: 'false',
  });
  for (const k of ['AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN']) delete process.env[k];
  try { return loadConfig(); } finally { process.env = saved; }
}

function envFor(over: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: catalogPath,
    IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
    EXECUTOR_ENABLED: 'false', GITHUB_TOKEN: 'ghp_flood_test_token_not_real', EXECUTOR_POLL_MS: '500',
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

async function proposePending(g: GatewayProcess, title: string = randomUUID()): Promise<{ id: string; runId: string; hash: string }> {
  const p = await call(g, 'POST', '/actions', AGENT_TOKEN, { idempotency_key: randomUUID(), tool_name: 'create_pull_request', payload: prPayload(title) });
  expect(p.status).toBe(202);
  const id = p.json['correlation_id'] as string;
  const d = await call(g, 'GET', `/approval/${id}/detail`, APPROVER_TOKEN);
  const { rows } = await admin.query<{ id: string }>('SELECT id FROM action_runs WHERE correlation_id = $1', [id]);
  return { id, runId: rows[0]!.id, hash: d.json['binding_hash'] as string };
}

function logLines(g: GatewayProcess): Array<Record<string, unknown>> {
  return g.stdout().split('\n').filter(Boolean).flatMap(l => {
    try { return [JSON.parse(l) as Record<string, unknown>]; } catch { return []; }
  });
}

/** Audit events stored for these runs (by the gateway or anyone). */
async function eventCount(runIds: string[]): Promise<number> {
  const { rows } = await admin.query<{ n: string }>('SELECT count(*) AS n FROM audit_events WHERE action_run_id = ANY($1::uuid[])', [runIds]);
  return Number(rows[0]!.n);
}

async function states(runIds: string[]): Promise<Record<string, number>> {
  const { rows } = await admin.query<{ current_state: string; n: string }>(
    'SELECT current_state, count(*) AS n FROM action_runs WHERE id = ANY($1::uuid[]) GROUP BY 1', [runIds]);
  return Object.fromEntries(rows.map(r => [r.current_state, Number(r.n)]));
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });

  tmp = mkdtempSync(join(tmpdir(), 'pactra-flood-'));
  stubLog = join(tmp, 'calls.jsonl');
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));

  const config = configFor();
  await createIdentity(admin, config, AGENT, 'agent', tokenHash(AGENT_TOKEN));
  await createIdentity(admin, config, 'flood-approver', 'approver', tokenHash(APPROVER_TOKEN));
  gw = await startGateway('FL', envFor());
});

afterAll(async () => {
  await gw?.stop('SIGKILL');
  for (const g of extra) await g.stop('SIGKILL');
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('B1: the database sets created_at and bounds the TTL', () => {
  it('a row dated 1970 (or 3000) is stored with the database\'s time, so it can\'t sort first or rate-limit an agent for good', async () => {
    const before = Date.now();
    const old = await junkRuns(app, 3, { state: 'proposed', createdAt: `'1970-01-01'::timestamptz` });
    const future = await junkRuns(app, 3, { state: 'proposed', actor: AGENT, createdAt: `'3000-01-01'::timestamptz` });
    const { rows } = await admin.query<{ created_at: Date; updated_at: Date }>(
      'SELECT created_at, updated_at FROM action_runs WHERE id = ANY($1::uuid[])', [[...old, ...future].map(r => r.id)]);
    for (const r of rows) {
      // 1ddc867: 1970-01-01 and 3000-01-01 as sent
      expect(r.created_at.getTime()).toBeGreaterThanOrEqual(before - 5_000);
      expect(r.created_at.getTime()).toBeLessThanOrEqual(Date.now() + 5_000);
      expect(r.updated_at.getTime()).toBeLessThanOrEqual(Date.now() + 5_000);
    }
  });

  it('a TTL more than 7 days ahead is refused', async () => {
    await expect(junkRuns(app, 1, { state: 'proposed', ttl: `clock_timestamp() + interval '10 years'` }))
      .rejects.toThrow(/ttl_expires_at/); // 1ddc867: accepted
    await expect(junkRuns(app, 1, { state: 'proposed', ttl: `clock_timestamp() + interval '6 days'` })).resolves.toHaveLength(1);
  });

  it('updated_at can\'t be set in the future (a run pinned to the top of History)', async () => {
    const [r] = await junkRuns(app, 1, { state: 'proposed' });
    await expect(app.query(`UPDATE action_runs SET updated_at = '3000-01-01' WHERE id = $1`, [r!.id]))
      .rejects.toThrow(/updated_at/); // 1ddc867: accepted
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('B3: approvers find verified pending runs behind junk', () => {
  let junk: Array<{ id: string; correlationId: string }> = [];
  let genuine: { id: string };

  beforeAll(async () => {
    // Finding B as reported: 500 rows dated 1970, TTL 10 years asked for (now refused: 6 days), then pending.
    junk = await junkRuns(app, 500, { state: 'pending_approval', createdAt: `'1970-01-01'::timestamptz` });
    // Half of them with a junk proposed event (it can't carry a valid HMAC).
    await junkEvents(app, junk.slice(0, 250).map(r => junkProposal(r)));
    genuine = await proposePending(gw, 'queue-genuine');
  });

  it('page 1 holds the genuine run and only verified runs; the junk is counted', async () => {
    const res = await call(gw, 'GET', '/runs?state=pending_approval&limit=25', APPROVER_TOKEN);
    expect(res.status).toBe(200);
    const runs = res.json['runs'] as Array<{ correlation_id: string; verified: boolean }>;
    expect(runs.map(r => r.correlation_id)).toContain(genuine.id); // 1ddc867: page 21
    expect(runs.every(r => r.verified)).toBe(true); // 1ddc867: 25 unverified rows
    expect(res.json['unverified_hidden']).toBe(500);
    expect(res.json['unverified_hidden_exact']).toBe(true);
    expect(res.json['scan_stopped_early']).toBe(false);
  });

  it('include_unverified=true still lists them, marked', async () => {
    const res = await call(gw, 'GET', '/runs?state=pending_approval&limit=25&include_unverified=true', APPROVER_TOKEN);
    expect(res.status).toBe(200);
    const runs = res.json['runs'] as Array<{ verified: boolean }>;
    expect(runs).toHaveLength(25);
    expect(runs.some(r => !r.verified)).toBe(true);
  });

  it('History (terminal states, newest first) hides unverified rows too', async () => {
    const rejected = await junkRuns(app, 30, { state: 'pending_approval' });
    await app.query(`UPDATE action_runs SET current_state = 'rejected' WHERE id = ANY($1::uuid[])`, [rejected.map(r => r.id)]);
    const res = await call(gw, 'GET', '/runs?state=rejected,expired,executed,failed,blocked&sort=updated_at_desc&limit=25', APPROVER_TOKEN);
    expect(res.status).toBe(200);
    expect((res.json['runs'] as Array<{ verified: boolean }>).every(r => r.verified)).toBe(true);
    expect(res.json['unverified_hidden']).toBe(30);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('B4: the executor and the sweeper behind junk', () => {
  it('executor: a genuine approved run behind 300 junk runs is executed, and nothing is written for the junk', async () => {
    const approved = await junkRuns(app, 200, { state: 'approved' });
    const executing = await junkRuns(app, 100, { state: 'executing' });
    const junk = [...approved, ...executing];
    await junkEvents(app, junk.slice(0, 150).map(r => junkProposal(r)));
    const before = await eventCount(junk.map(r => r.id));

    const run = await proposePending(gw, 'exec-genuine');
    expect((await call(gw, 'POST', `/approval/${run.id}/approve`, APPROVER_TOKEN, { binding_hash: run.hash })).status).toBe(200);

    const ex = await startGateway('FL-EX', envFor({ EXECUTOR_ENABLED: 'true' }));
    extra.push(ex);
    await waitFor('the genuine run to be executed', async () => {
      const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [run.runId]);
      return rows[0]?.current_state === 'executed';
    }, 30_000);
    await new Promise(r => setTimeout(r, 1_500)); // a few more polls
    expect(await states(junk.map(r => r.id))).toEqual({ approved: 200, executing: 100 }); // 1ddc867: all failed
    expect(await eventCount(junk.map(r => r.id))).toBe(before); // 1ddc867: one gateway event per junk run
    const calls = existsSync(stubLog) ? readFileSync(stubLog, 'utf8').split('\n').filter(l => l.includes('"exec-genuine"')).length : 0;
    expect(calls).toBe(1);
    // Reported, but capped: not one line per junk run per poll.
    const junkLines = logLines(ex).filter(l => l['step'] === 'run_unproven' || l['step'] === 'executor_proof_refused');
    expect(junkLines.length).toBeLessThanOrEqual(20);
    await ex.stop('SIGTERM');
  });

  it('sweeper: a genuine run past its TTL is expired behind 300 junk runs past theirs, and nothing is written for the junk', async () => {
    const junk = await junkRuns(app, 300, { state: 'pending_approval', ttl: `clock_timestamp() - interval '1 minute'` });
    await junkEvents(app, junk.slice(0, 150).map(r => junkProposal(r)));
    const before = await eventCount(junk.map(r => r.id));

    const short = await startGateway('FL-TTL', envFor({ TTL_DEFAULT_SECONDS: '2' }));
    extra.push(short);
    const run = await proposePending(short, 'expire-genuine');
    await waitFor('the genuine run to expire', async () => {
      const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [run.runId]);
      return rows[0]?.current_state === 'expired';
    }, 30_000);
    await new Promise(r => setTimeout(r, 1_500));
    expect(await states(junk.map(r => r.id))).toEqual({ pending_approval: 300 }); // 1ddc867: all expired
    expect(await eventCount(junk.map(r => r.id))).toBe(before); // 1ddc867: one gateway event per junk run
    await short.stop('SIGTERM');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('C: security alert lines per read are capped', () => {
  it('a run with 2000 junk quorum_vote events: one read logs at most 5 lines about them, and one count', async () => {
    const run = await proposePending(gw, 'alert-cap');
    await junkEvents(app, Array.from({ length: 2000 }, () => ({
      runId: run.runId, type: 'quorum_vote', actor: 'flood-approver', payloadHash: run.hash,
      metadata: { correlation_id: run.id, approver_id: 'flood-approver' },
    })));
    const linesBefore = logLines(gw).length;
    const res = await call(gw, 'GET', `/approval/${run.id}/detail`, APPROVER_TOKEN);
    expect(res.status).toBe(200);
    const lines = logLines(gw).slice(linesBefore);
    const perEvent = lines.filter(l => l['step'] === 'audit_event_unverified' && l['runId'] === run.runId);
    expect(perEvent.length).toBeLessThanOrEqual(5); // 1ddc867: one line per junk event (937 here)
    const summary = lines.filter(l => l['step'] === 'audit_event_unverified_more' && l['runId'] === run.runId);
    expect(summary).toHaveLength(1);
    expect(summary[0]!['more']).toBe(2000 - perEvent.length);

    // A second read: no new per-event lines (reported once), and the count isn't repeated either.
    const mark = logLines(gw).length;
    expect((await call(gw, 'GET', `/approval/${run.id}/detail`, APPROVER_TOKEN)).status).toBe(200);
    const again = logLines(gw).slice(mark).filter(l => l['runId'] === run.runId && String(l['step']).startsWith('audit_event_unverified'));
    expect(again.length).toBeLessThanOrEqual(1);
  });
});
