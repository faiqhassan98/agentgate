/**
 * Black-box database-outage tests of the BUILT gateway (dist/server.js).
 *
 * Every gateway process reaches Postgres through its own PgProxy
 * (test/helpers/pgProxy.ts), so a test can:
 *  - take the database away and bring it back (proxy cut + pg_terminate_backend
 *    of every app backend: what a restart or failover looks like to the gateway);
 *  - terminate one backend in the middle of a transaction (admin terminate);
 *  - lose the connection exactly at COMMIT, before or after Postgres commits.
 * No container is touched.
 *
 * Executor tests run two gateway instances with executors against one database.
 * GitHub is test/fixtures/fetchStub.cjs; it records every call with the run's
 * idempotency key (sent as the PR title) and can hold a call open.
 *
 * After each test: no gateway process exited, nothing was logged as an
 * uncaught exception, and verify-chain passes.
 */
import { spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { FaultSwitch, PgProxy } from './helpers/pgProxy';
import { DIST_DIR, startGateway, waitFor, type GatewayProcess } from './helpers/gatewayProcess';
import { runVerify } from '../src/cli/verify-chain';
import { makeKeyRing } from '../src/config';
import { verifyReceiptSig } from '../src/receipt/signer';
import { repairMissingReceipts, type RepairContext } from '../src/receipt/repair';
import type { ApprovalReceipt } from '../src/receipt/types';

jest.setTimeout(90_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'outage-app-pw-not-a-secret';
const AGENT_TOKEN = 'outage-agent-token-32-chars-min!!';
const APPROVER_TOKEN = 'outage-approver-token-32-chars-min';
const AGENT_ID = 'agent-outage';
const APPROVER_ID = 'approver-outage';
const AUDIT_KEY = 'outage-audit-key-that-is-32-chars!';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const RECEIPT_PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const RECEIPT_PUB = createPublicKey(createPrivateKey({ key: RECEIPT_PRIV, format: 'der', type: 'pkcs8' }))
  .export({ format: 'der', type: 'spki' });

let admin: Pool;
let tmp = '';
let stubLog = '';
let catalogPath = '';
let verifierUrl = '';
const gateways = new Map<string, GatewayProcess>();
const gatewayEnv = new Map<string, NodeJS.ProcessEnv>();
const proxies = new Map<string, PgProxy>();
const faults = new FaultSwitch();
/** Appended to the gateways' DATABASE_URL (the stall tests set a short statement_timeout). */
let appUrlQuery = '';

function baseEnv(): NodeJS.ProcessEnv {
  return {
    LOG_LEVEL: 'info', CATALOG_PATH: catalogPath,
    AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'d'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'outage-redaction-key-32-chars-min!',
    RECEIPT_SIGNING_KEYS: `rk1:${RECEIPT_PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    EXECUTOR_ENABLED: 'true', GITHUB_TOKEN: 'ghp_outage_test_token_not_real', EXECUTOR_POLL_MS: '500',
    EXPIRY_SWEEP_INTERVAL_MS: '1000', EXECUTING_STALE_SECONDS: '30',
    FETCH_STUB_LOG: stubLog, FETCH_STUB_RECORD_TITLE: '1', FETCH_STUB_HOLD_DIR: tmp,
  };
}

async function startInstance(name: string, env: NodeJS.ProcessEnv = {}): Promise<GatewayProcess> {
  let proxy = proxies.get(name);
  if (!proxy) {
    const u = new URL(DB_URL);
    proxy = new PgProxy({ host: u.hostname, port: Number(u.port || 5432) }, faults);
    await proxy.start();
    proxies.set(name, proxy);
  }
  const u = new URL(DB_URL);
  const appUrl = proxy.url(`postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}${appUrlQuery}`);
  const gw = await startGateway(name, { ...baseEnv(), DATABASE_URL: appUrl, ...env });
  gateways.set(name, gw);
  gatewayEnv.set(name, env);
  return gw;
}

async function stopAll(): Promise<void> {
  await Promise.all([...gateways.values()].map(g => g.stop('SIGKILL')));
  gateways.clear();
}

/** Fresh database, app role able to log in, and the given gateway instances. */
async function freshWorld(names: string[], env: NodeJS.ProcessEnv = {}): Promise<void> {
  await stopAll();
  for (const p of proxies.values()) p.restore();
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  await admin.query(`DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verifier_test') THEN
      CREATE ROLE verifier_test LOGIN PASSWORD 'verifier_test_pw' IN ROLE agentgate_verifier;
    END IF; END $$`);
  if (existsSync(stubLog)) unlinkSync(stubLog);
  await Promise.all(names.map(n => startInstance(n, env)));
}

// ── Database control ─────────────────────────────────────────────────────────
async function terminateAppBackends(where = 'true'): Promise<number> {
  const { rows } = await admin.query<{ n: string }>(
    `SELECT count(pg_terminate_backend(pid))::text AS n FROM pg_stat_activity
      WHERE usename = 'agentgate_app' AND datname = current_database() AND (${where})`,
  );
  return Number(rows[0]!.n);
}

/** What a Postgres restart looks like to the gateways: every connection dies, new ones are refused. */
async function databaseDown(): Promise<void> {
  for (const p of proxies.values()) p.cut();
  await terminateAppBackends();
}

function databaseUp(): void {
  for (const p of proxies.values()) { p.restore(); p.unstall(); }
}

/** A silent network stall: nothing is forwarded either way, nothing is closed. */
function networkStall(): void {
  for (const p of proxies.values()) p.stall();
}

/** Holds the audit chain-head row lock, so any transaction that writes an audit event waits. */
async function holdChainHead(): Promise<{ release(): Promise<void> }> {
  const c = await admin.connect();
  await c.query('BEGIN');
  await c.query('SELECT 1 FROM audit_chain_head WHERE id = 1 FOR UPDATE');
  return { async release() { await c.query('ROLLBACK').catch(() => undefined); c.release(); } };
}

async function waitingAppBackends(): Promise<number> {
  const { rows } = await admin.query<{ n: string }>(
    `SELECT count(*)::text AS n FROM pg_stat_activity
      WHERE usename = 'agentgate_app' AND datname = current_database() AND wait_event_type = 'Lock'`,
  );
  return Number(rows[0]!.n);
}

// ── HTTP ─────────────────────────────────────────────────────────────────────
interface Reply { status: number; json: Record<string, unknown>; retryAfter: string | null }

async function call(gw: GatewayProcess, method: string, path: string, token?: string, body?: object): Promise<Reply> {
  const headers: Record<string, string> = {};
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(gw.base + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  let json: Record<string, unknown> = {};
  try { json = await res.json() as Record<string, unknown>; } catch { /* not JSON */ }
  return { status: res.status, json, retryAfter: res.headers.get('retry-after') };
}

function propose(gw: GatewayProcess, key: string): Promise<Reply> {
  return call(gw, 'POST', '/actions', AGENT_TOKEN, {
    idempotency_key: key, tool_name: 'create_pull_request',
    payload: { owner: 'octo', repo: 'ok', title: key, body: 'b', head: 'feature', base: 'main' },
  });
}

async function proposePending(gw: GatewayProcess, key: string): Promise<{ id: string; hash: string }> {
  const p = await propose(gw, key);
  expect(p.status).toBe(202);
  const id = p.json['correlation_id'] as string;
  const d = await call(gw, 'GET', `/approval/${id}/detail`, APPROVER_TOKEN);
  expect(d.status).toBe(200);
  return { id, hash: d.json['binding_hash'] as string };
}

function approve(gw: GatewayProcess, run: { id: string; hash: string }): Promise<Reply> {
  return call(gw, 'POST', `/approval/${run.id}/approve`, APPROVER_TOKEN, { binding_hash: run.hash });
}

async function proposeApproved(gw: GatewayProcess, key: string): Promise<string> {
  const run = await proposePending(gw, key);
  const a = await approve(gw, run);
  expect(a.status).toBe(200);
  return run.id;
}

// ── Observations ─────────────────────────────────────────────────────────────
function githubCalls(key: string): Array<{ name: string }> {
  if (!existsSync(stubLog)) return [];
  return readFileSync(stubLog, 'utf8').split('\n').filter(Boolean)
    .map(l => JSON.parse(l) as { host: string; title?: string; name: string })
    .filter(c => c.host === 'api.github.com' && c.title === key);
}

async function stateOf(id: string): Promise<string | undefined> {
  const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE correlation_id = $1', [id]);
  return rows[0]?.current_state;
}

async function waitState(id: string, state: string, ms = 30_000): Promise<void> {
  await waitFor(`run to be ${state}`, async () => (await stateOf(id)) === state, ms, 200);
}

/** The reason recorded on the run's latest state change. */
async function lastReason(id: string): Promise<string | null> {
  const { rows } = await admin.query<{ reason: string | null }>(
    `SELECT ae.metadata->>'reason' AS reason FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
      WHERE ar.correlation_id = $1 AND ae.metadata ? 'to' ORDER BY ae.seq_no DESC LIMIT 1`, [id]);
  return rows[0]?.reason ?? null;
}

async function eventCount(id: string, type: string): Promise<number> {
  const { rows } = await admin.query<{ n: string }>(
    `SELECT count(*)::text AS n FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
      WHERE ar.correlation_id = $1 AND ae.event_type = $2`, [id, type]);
  return Number(rows[0]!.n);
}

function heldBy(): string | null {
  const f = readdirSync(tmp).find(n => n.startsWith('held-'));
  return f ? f.slice('held-'.length) : null;
}

function holdCalls(): void { writeFileSync(join(tmp, 'hold'), ''); }
function releaseCalls(): void { writeFileSync(join(tmp, 'release'), ''); }
function clearHold(): void {
  for (const f of readdirSync(tmp)) if (f === 'hold' || f === 'release' || f.startsWith('held-')) rmSync(join(tmp, f));
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

async function expectHealthyAfterwards(): Promise<void> {
  for (const gw of gateways.values()) {
    expect({ name: gw.name, exit: gw.exit() }).toEqual({ name: gw.name, exit: null });
    expect(gw.stdout()).not.toContain('uncaught exception');
    expect(gw.stderr()).toBe('');
  }
  const v = await runVerify({ databaseUrl: verifierUrl, keyRing: makeKeyRing(AUDIT_KEY, 'k1'), batch: 500, headFile: null });
  expect(v).toEqual({ exitCode: 0, output: expect.stringContaining('"ok":true') });
  const { rows } = await admin.query<{ n: string }>(
    `SELECT count(*)::text AS n FROM action_runs WHERE current_state IN ('approved', 'executing')`);
  expect(Number(rows[0]!.n)).toBe(0); // no stuck run
}

// ── Lifecycle ────────────────────────────────────────────────────────────────
beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  tmp = mkdtempSync(join(tmpdir(), 'pactra-outage-'));
  stubLog = join(tmp, 'fetch-calls.jsonl');
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));
  verifierUrl = DB_URL.replace(/^postgres:\/\/[^@]+@/, 'postgres://verifier_test:verifier_test_pw@');
});

// A crash fails the test it happened in (expectHealthyAfterwards); the next
// test gets a running instance again, so each test shows its own result.
beforeEach(async () => {
  for (const [name, gw] of [...gateways]) {
    if (gw.exit() !== null) await startInstance(name, gatewayEnv.get(name));
  }
});

afterEach(() => {
  faults.disarm();
  databaseUp();
  clearHold();
});

afterAll(async () => {
  await stopAll();
  for (const p of proxies.values()) await p.close();
  if (admin) await admin.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('requests and the sweeper', () => {
  let gw: GatewayProcess;
  beforeAll(async () => { await freshWorld(['A'], { TTL_DEFAULT_SECONDS: '4' }); });
  beforeEach(() => { gw = gateways.get('A')!; });

  it('idle pool connections terminated by an admin: the next request works', async () => {
    expect((await call(gw, 'GET', '/audit', APPROVER_TOKEN)).status).toBe(200);
    expect(await terminateAppBackends()).toBeGreaterThan(0);
    await sleep(300);
    expect((await call(gw, 'GET', '/audit', APPROVER_TOKEN)).status).toBe(200);
    await expectHealthyAfterwards();
  });

  it('a request whose backend is terminated mid-transaction gets 503 + Retry-After; a retry makes exactly one run', async () => {
    const lock = await holdChainHead();
    let reply: Reply;
    try {
      const pending = propose(gw, 'req-mid-tx');
      await waitFor('the request to wait on the chain head', async () => (await waitingAppBackends()) > 0);
      await terminateAppBackends(`wait_event_type = 'Lock'`);
      reply = await pending;
    } finally {
      await lock.release();
    }
    expect(reply.status).toBe(503);
    expect(reply.retryAfter).toBe('1');
    await sleep(500);
    expect(gw.exit()).toBeNull();

    const retry = await propose(gw, 'req-mid-tx');
    expect(retry.status).toBe(202);
    const { rows } = await admin.query('SELECT 1 FROM action_runs WHERE idempotency_key = $1', ['req-mid-tx']);
    expect(rows).toHaveLength(1);
    await waitState(retry.json['correlation_id'] as string, 'expired'); // TTL 4 s; nothing left pending
    await expectHealthyAfterwards();
  });

  it('database down: API 503 + Retry-After, /ready 503, /health 200; it recovers on its own', async () => {
    await databaseDown();
    const r = await propose(gw, 'req-db-down');
    expect(r.status).toBe(503);
    expect(r.retryAfter).toBe('1');
    expect((await call(gw, 'GET', '/audit', APPROVER_TOKEN)).status).toBe(503);
    const ready = await call(gw, 'GET', '/ready');
    expect(ready.status).toBe(503);
    expect(ready.json).toEqual({ ok: false, reason: 'db_unavailable' });
    expect((await call(gw, 'GET', '/health')).status).toBe(200);
    await sleep(2_000); // executor and sweeper keep running into the outage
    expect(gw.exit()).toBeNull();

    databaseUp();
    await waitFor('/ready', async () => (await call(gw, 'GET', '/ready')).status === 200);
    const after = await propose(gw, 'req-db-down');
    expect(after.status).toBe(202);
    await waitState(after.json['correlation_id'] as string, 'expired');
    await expectHealthyAfterwards();
  });

  it('a sweeper transaction whose backend is terminated: no crash; it backs off and expires the run later', async () => {
    const p = await propose(gw, 'sweep-mid-tx');
    expect(p.status).toBe(202);
    const id = p.json['correlation_id'] as string;
    const lock = await holdChainHead();
    try {
      // TTL is 4 s: the sweeper's expire transaction then waits on the chain head.
      await waitFor('the sweeper to wait on the chain head', async () => (await waitingAppBackends()) > 0, 15_000);
      expect(await terminateAppBackends(`wait_event_type = 'Lock'`)).toBeGreaterThan(0);
    } finally {
      await lock.release();
    }
    await waitState(id, 'expired');
    expect(await eventCount(id, 'expired')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('verify-chain losing its connection mid-run exits 3 (error), never 0 or 1', async () => {
    const u = new URL(DB_URL);
    const proxy = new PgProxy({ host: u.hostname, port: Number(u.port || 5432) });
    await proxy.start();
    try {
      void proxy.faults.arm({ kind: 'marker', marker: 'FROM audit_events' });
      const res = await new Promise<{ code: number | null; out: string; err: string }>(resolve => {
        const child = spawn(process.execPath, [join(DIST_DIR, 'cli', 'verify-chain.js')], {
          env: { PATH: process.env['PATH'], DATABASE_URL_VERIFIER: proxy.url(verifierUrl), AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1' },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let out = ''; let err = '';
        child.stdout.setEncoding('utf8').on('data', (d: string) => { out += d; });
        child.stderr.setEncoding('utf8').on('data', (d: string) => { err += d; });
        child.on('exit', code => resolve({ code, out, err }));
      });
      expect(proxy.faults.fired).toBe(1);
      expect(res.code).toBe(3);
      expect(res.out).not.toContain('"ok":true');
      expect(res.err).toMatch(/^Error: /);
    } finally {
      await proxy.close();
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('executor: two instances against one database', () => {
  beforeAll(async () => { await freshWorld(['A', 'B']); });

  it('claim COMMIT lost before it reaches Postgres: the run is claimed again and called exactly once', async () => {
    const fired = faults.arm({ kind: 'commit', landed: false, marker: 'execution_claimed_at = clock_timestamp()' });
    const id = await proposeApproved(gateways.get('A')!, 'claim-not-landed');
    await fired;
    await waitState(id, 'executed');
    expect(githubCalls('claim-not-landed')).toHaveLength(1);
    expect(await eventCount(id, 'executing')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('claim COMMIT lands but the reply is lost: never called; recorded as failed NOT_EXECUTED for exactly that claim', async () => {
    const fired = faults.arm({ kind: 'commit', landed: true, marker: 'execution_claimed_at = clock_timestamp()' });
    const id = await proposeApproved(gateways.get('B')!, 'claim-landed');
    await fired;
    await waitState(id, 'failed');
    expect(await lastReason(id)).toBe('NOT_EXECUTED');
    await sleep(1_500); // neither instance may pick it up afterwards
    expect(githubCalls('claim-landed')).toHaveLength(0);
    expect(await eventCount(id, 'failed')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('database lost while the call is in flight: the result is recorded once the database is back', async () => {
    holdCalls();
    const id = await proposeApproved(gateways.get('A')!, 'mid-call');
    await waitFor('a held GitHub call', () => heldBy() !== null);
    await databaseDown();
    releaseCalls();
    await sleep(2_500); // the call returns; recording it fails while the database is down
    for (const gw of gateways.values()) expect(gw.exit()).toBeNull();
    expect(await stateOf(id)).toBe('executing');

    databaseUp();
    await waitState(id, 'executed');
    expect(githubCalls('mid-call')).toHaveLength(1);
    expect(await eventCount(id, 'executed')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('result COMMIT lands but the reply is lost: one executed event, nothing written twice', async () => {
    const fired = faults.arm({ kind: 'commit', landed: true, marker: 'SET execution_result' });
    const id = await proposeApproved(gateways.get('B')!, 'record-landed');
    await fired;
    await waitState(id, 'executed');
    await sleep(2_000); // the retry runs and must change nothing
    expect(githubCalls('record-landed')).toHaveLength(1);
    expect(await eventCount(id, 'executed')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('result COMMIT lost before it reaches Postgres: the result is recorded by the retry', async () => {
    const fired = faults.arm({ kind: 'commit', landed: false, marker: 'SET execution_result' });
    const id = await proposeApproved(gateways.get('A')!, 'record-not-landed');
    await fired;
    await waitState(id, 'executed');
    expect(githubCalls('record-not-landed')).toHaveLength(1);
    expect(await eventCount(id, 'executed')).toBe(1);
    await expectHealthyAfterwards();
  });

  /** Holds a call, takes the database away, lets the call return: its result is queued in the instance that made it. */
  async function queuedResultIn(key: string): Promise<{ id: string; runId: string; gw: GatewayProcess }> {
    holdCalls();
    const id = await proposeApproved(gateways.get('A')!, key);
    await waitFor('a held GitHub call', () => heldBy() !== null);
    const gw = gateways.get(heldBy()!)!;
    await databaseDown();
    releaseCalls();
    await waitFor('the result to be queued', () => gw.stdout().includes('"step":"executor_outcome_queued"'));
    const { rows } = await admin.query<{ id: string }>('SELECT id FROM action_runs WHERE correlation_id = $1', [id]);
    return { id, runId: rows[0]!.id, gw };
  }

  it('shutdown while the database is down: keeps trying for a bounded time, then names the runs it could not record', async () => {
    const { id, runId, gw } = await queuedResultIn('shutdown-db-down');
    const t0 = Date.now();
    await gw.stop('SIGTERM');
    const took = Date.now() - t0;
    expect(gw.exit()).toBe(0);
    expect(took).toBeGreaterThanOrEqual(4_000); // EXECUTOR_SHUTDOWN_FLUSH_MS = 5 s of retries
    expect(took).toBeLessThan(15_000);
    const line = gw.stdout().split('\n').filter(Boolean).map(l => JSON.parse(l) as Record<string, unknown>)
      .find(l => l['step'] === 'executor_shutdown');
    expect(line).toMatchObject({ run_ids: [runId] });

    databaseUp();
    await startInstance(gw.name);
    expect(await stateOf(id)).toBe('executing');
    await admin.query(`UPDATE action_runs SET updated_at = clock_timestamp() - interval '1 hour' WHERE correlation_id = $1`, [id]);
    await waitState(id, 'outcome_unknown'); // the result was lost with the process: never retried as a call
    expect(githubCalls('shutdown-db-down')).toHaveLength(1);
    await expectHealthyAfterwards();
  });

  it('shutdown while the database comes back: the queued result is recorded before the process exits', async () => {
    const { id, gw } = await queuedResultIn('shutdown-db-back');
    const stopping = gw.stop('SIGTERM');
    await sleep(1_000);
    databaseUp();
    await stopping;
    expect(gw.exit()).toBe(0);
    expect(await stateOf(id)).toBe('executed');
    expect(gw.stdout()).toContain('executor: queued outcome recorded');
    expect(gw.stdout()).not.toContain('"step":"executor_shutdown"');
    expect(githubCalls('shutdown-db-back')).toHaveLength(1);
    await startInstance(gw.name);
    await expectHealthyAfterwards();
  });

  it('gateway killed mid-call and restarted: no second call; the run ends outcome_unknown', async () => {
    holdCalls();
    const id = await proposeApproved(gateways.get('A')!, 'killed-mid-call');
    await waitFor('a held GitHub call', () => heldBy() !== null);
    const victim = heldBy()!;
    await gateways.get(victim)!.stop('SIGKILL');
    gateways.delete(victim);
    await startInstance(victim);
    releaseCalls();
    await sleep(3_000);
    expect(await stateOf(id)).toBe('executing');
    // Instead of waiting EXECUTING_STALE_SECONDS: make the claim look old.
    await admin.query(`UPDATE action_runs SET updated_at = clock_timestamp() - interval '1 hour' WHERE correlation_id = $1`, [id]);
    await waitState(id, 'outcome_unknown');
    expect(githubCalls('killed-mid-call')).toHaveLength(1);
    await expectHealthyAfterwards();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('silent network stall: the proxy stops forwarding but closes nothing', () => {
  // statement_timeout 1 s for the gateways' sessions: their client-side query
  // timeout is then 6 s (statement_timeout + 5 s), so a stall is noticed quickly.
  beforeAll(async () => {
    appUrlQuery = `?options=${encodeURIComponent('-c statement_timeout=1000')}`;
    await freshWorld(['A', 'B'], { TTL_DEFAULT_SECONDS: '6' });
  });
  afterAll(() => { appUrlQuery = ''; });

  it('the gateways derive the client-side query timeout from the session statement_timeout', () => {
    for (const gw of gateways.values()) {
      expect(gw.stdout()).toContain('"statement_timeout_ms":1000,"query_timeout_ms":6000');
    }
  });

  it('a request stalled mid-transaction gets 503 + Retry-After after the query timeout; a retry makes exactly one run', async () => {
    const A = gateways.get('A')!;
    const fired = faults.arm({ kind: 'marker', marker: 'INSERT INTO action_runs', stall: true });
    const t0 = performance.now();
    const r = await propose(A, 'stall-req');
    const took = performance.now() - t0;
    await fired;
    expect(r.status).toBe(503);
    expect(r.retryAfter).toBe('1');
    expect(took).toBeGreaterThan(5_000);
    expect(took).toBeLessThan(15_000);
    expect(A.exit()).toBeNull();

    const retry = await propose(A, 'stall-req');
    expect(retry.status).toBe(202);
    const { rows } = await admin.query('SELECT 1 FROM action_runs WHERE idempotency_key = $1', ['stall-req']);
    expect(rows).toHaveLength(1);
    await waitState(retry.json['correlation_id'] as string, 'expired'); // TTL 6 s
    await expectHealthyAfterwards();
  });

  it('claim COMMIT stalled before it reaches Postgres: the claim is rolled back, the run is claimed again and called exactly once', async () => {
    const fired = faults.arm({ kind: 'commit', landed: false, marker: 'execution_claimed_at = clock_timestamp()', stall: true });
    const id = await proposeApproved(gateways.get('A')!, 'stall-claim-not-landed');
    await fired;
    await waitState(id, 'executed');
    expect(githubCalls('stall-claim-not-landed')).toHaveLength(1);
    expect(await eventCount(id, 'executing')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('claim COMMIT lands but the reply stalls: never called; recorded as failed NOT_EXECUTED', async () => {
    const fired = faults.arm({ kind: 'commit', landed: true, marker: 'execution_claimed_at = clock_timestamp()', stall: true });
    const id = await proposeApproved(gateways.get('B')!, 'stall-claim-landed');
    await fired;
    await waitState(id, 'failed');
    expect(await lastReason(id)).toBe('NOT_EXECUTED');
    await sleep(1_500);
    expect(githubCalls('stall-claim-landed')).toHaveLength(0);
    expect(await eventCount(id, 'failed')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('result COMMIT lands but the reply stalls: one executed event, nothing written twice', async () => {
    const fired = faults.arm({ kind: 'commit', landed: true, marker: 'SET execution_result', stall: true });
    const id = await proposeApproved(gateways.get('B')!, 'stall-record-landed');
    await fired;
    await waitState(id, 'executed');
    await sleep(8_000); // the stalled COMMIT times out (6 s); the retry must change nothing
    expect(githubCalls('stall-record-landed')).toHaveLength(1);
    expect(await eventCount(id, 'executed')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('result COMMIT stalled before it reaches Postgres: the result is recorded by the retry', async () => {
    const fired = faults.arm({ kind: 'commit', landed: false, marker: 'SET execution_result', stall: true });
    const id = await proposeApproved(gateways.get('A')!, 'stall-record-not-landed');
    await fired;
    await waitState(id, 'executed');
    expect(githubCalls('stall-record-not-landed')).toHaveLength(1);
    expect(await eventCount(id, 'executed')).toBe(1);
    await expectHealthyAfterwards();
  });

  it('whole network stalled (executor, sweeper, requests): 503s, no crash; it recovers and expires the run once', async () => {
    const A = gateways.get('A')!;
    const p = await propose(A, 'stall-all');
    expect(p.status).toBe(202);
    const id = p.json['correlation_id'] as string;
    networkStall();
    const t0 = performance.now();
    const during = await call(A, 'GET', '/audit', APPROVER_TOKEN);
    expect(during.status).toBe(503);
    expect(performance.now() - t0).toBeLessThan(15_000);
    expect((await call(A, 'GET', '/health')).status).toBe(200);
    await sleep(8_000); // TTL (6 s) passes while stalled: the sweeper's expiry can't get through
    for (const gw of gateways.values()) expect(gw.exit()).toBeNull();
    expect(await stateOf(id)).toBe('pending_approval');

    databaseUp();
    await waitState(id, 'expired', 45_000);
    expect(await eventCount(id, 'expired')).toBe(1);
    await waitFor('/ready', async () => (await call(A, 'GET', '/ready')).status === 200, 30_000);
    await expectHealthyAfterwards();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('approval receipts', () => {
  beforeAll(async () => { await freshWorld(['A', 'B']); });

  /** The gateways' repair context, for in-process repair with the minimum age off. */
  function repairCtx(): RepairContext {
    return {
      auditKeys: makeKeyRing(AUDIT_KEY, 'k1'),
      receiptKeys: makeKeyRing({ privateKey: RECEIPT_PRIV, publicKey: RECEIPT_PUB }, 'rk1'),
      payloadKeys: makeKeyRing(Buffer.from('d'.repeat(64), 'hex'), 'k1'),
      identityMode: 'env', approverId: APPROVER_ID,
    };
  }

  async function receipts(id: string): Promise<Array<{ receipt_json: ApprovalReceipt; signature: string }>> {
    const { rows } = await admin.query<{ receipt_json: ApprovalReceipt; signature: string }>(
      'SELECT receipt_json, signature FROM approval_receipts WHERE correlation_id = $1', [id]);
    return rows;
  }

  it('approval commits but the reply is 503: a retry answers INVALID_TRANSITION, the run is approved with its receipt; a gap is left alone while fresh, then repaired once', async () => {
    const A = gateways.get('A')!;
    // A normal approval, for comparison.
    const normalId = await proposeApproved(A, 'receipt-normal');
    await waitFor('normal receipt', async () => (await receipts(normalId)).length === 1);
    await waitState(normalId, 'executed'); // its claim must not meet the fault armed below

    const run = await proposePending(A, 'receipt-gap');
    const fired = faults.arm({ kind: 'commit', landed: true, marker: 'approved_by = $2' });
    const first = await approve(A, run);
    await fired;
    expect(first.status).toBe(503);
    expect(first.retryAfter).toBe('1');

    const retry = await approve(A, run);
    expect(retry.status).toBe(409);
    expect(retry.json).toEqual({ error: 'INVALID_TRANSITION' });
    await waitState(run.id, 'executed');

    // The receipt is written in the decision's own transaction (migration 027
    // design): the commit that landed carries it, so a lost reply leaves no gap.
    const inTx = await receipts(run.id);
    expect(inTx).toHaveLength(1);
    expect(verifyReceiptSig(inTx[0]!.receipt_json, inTx[0]!.signature, RECEIPT_PUB)).toBe(true);
    expect(inTx[0]!.receipt_json).not.toHaveProperty('repaired_at');

    // A gap as an older build could leave one (receipt written after commit): removed as superuser.
    const su = await admin.connect();
    try {
      await su.query('BEGIN');
      await su.query('SET LOCAL session_replication_role = replica');
      await su.query('DELETE FROM approval_receipts WHERE correlation_id = $1', [run.id]);
      await su.query('COMMIT');
    } finally { su.release(); }

    // The decision is fresh: both instances' sweepers (1 s interval) leave it to the
    // normal path for RECEIPT_REPAIR_MIN_AGE_SECONDS, so they never race it.
    await sleep(3_000);
    expect(await receipts(run.id)).toHaveLength(0);

    // Past the minimum age (here: switched off in process), repairs racing from two pools store it once.
    const ctx = repairCtx();
    const other = new Pool({ connectionString: DB_URL, max: 2 });
    try {
      const stats = await Promise.all([
        repairMissingReceipts(admin, ctx, 100, { minAgeSeconds: 0 }),
        repairMissingReceipts(other, ctx, 100, { minAgeSeconds: 0 }),
      ]);
      expect(stats.reduce((n, x) => n + x.stored, 0)).toBe(1);
    } finally {
      await other.end();
    }
    expect(await receipts(run.id)).toHaveLength(1);
    const [repaired] = await receipts(run.id);
    const [normal] = await receipts(normalId);
    expect(Object.keys(repaired!.receipt_json).sort()).toEqual([...Object.keys(normal!.receipt_json), 'repaired_at'].sort());
    expect(verifyReceiptSig(repaired!.receipt_json, repaired!.signature, RECEIPT_PUB)).toBe(true);

    const { rows: ev } = await admin.query<{ seq_no: string; event_hash: string; actor_id: string }>(
      `SELECT ae.seq_no, ae.event_hash, ae.actor_id FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
        WHERE ar.correlation_id = $1 AND ae.event_type = 'approved'`, [run.id]);
    expect(ev).toHaveLength(1);
    expect(repaired!.receipt_json).toMatchObject({
      correlation_id: run.id, decision: 'approved', approver_id: APPROVER_ID, binding_hash: run.hash,
      audit_seq_no: Number(ev[0]!.seq_no), audit_event_hash: ev[0]!.event_hash, key_id: 'rk1',
    });
    await expectHealthyAfterwards();
  });

  it('decisions made while signing was off are not repaired by instances that start with signing on', async () => {
    // A decision with no receipt: made by an instance without receipt signing (no receipt marker).
    await stopAll();
    await startInstance('C', { RECEIPT_SIGNING_KEYS: '', RECEIPT_SIGNING_ACTIVE_KEY_ID: '', EXECUTOR_ENABLED: 'false' });
    const C = gateways.get('C')!;
    const id = await proposeApproved(C, 'receipt-startup');
    const rejected = await proposePending(C, 'receipt-startup-rejected');
    expect((await call(C, 'POST', `/approval/${rejected.id}/reject`, APPROVER_TOKEN, {})).status).toBe(200);
    await sleep(500);
    expect(await receipts(id)).toHaveLength(0);
    await C.stop('SIGTERM');
    gateways.delete('C');

    // Two instances with signing on start at once. Their startup repair and sweepers
    // leave unmarked decisions alone: only the repair-receipts CLI backfills those.
    await Promise.all(['D', 'E'].map(n => startInstance(n)));
    await waitState(id, 'executed');
    await sleep(3_000);
    expect(await receipts(id)).toHaveLength(0);
    expect(await receipts(rejected.id)).toHaveLength(0);
    for (const n of ['D', 'E']) {
      expect(gateways.get(n)!.stdout()).not.toContain('receipt_repair');
    }
    // Not because they are fresh: with the minimum age off they are still left alone.
    expect(await repairMissingReceipts(admin, repairCtx(), 100, { minAgeSeconds: 0 })).toEqual({ examined: 0, stored: 0 });
    expect(await receipts(id)).toHaveLength(0);
    await expectHealthyAfterwards();
  });
});
