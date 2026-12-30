/**
 * Black-box log check of the BUILT gateway (dist/server.js, or PACTRA_SERVER_JS).
 *
 * Starts the real server as a child process at LOG_LEVEL=trace with canary
 * values for every secret (agent and approver tokens, HMAC/payload/receipt
 * keys, Slack and GitHub tokens, the database password) and for payload text,
 * drives it through success, 401, 403, 400, 404, 413, 429, 500, 503, Slack,
 * executor and sweeper paths, and captures everything it writes to stdout and
 * stderr. No canary may appear anywhere; stderr must stay empty; every stdout
 * line must be JSON.
 *
 * GitHub and Slack are replaced by test/fixtures/fetchStub.cjs (--require), whose
 * responses quote a canary and echo the Authorization header sent to them.
 *
 * 500 comes from revoking INSERT on action_runs; 503 from holding a lock past
 * the app role's lock_timeout; a NOLOGIN window covers connection failures.
 * Every change is undone in finally blocks and again in afterAll.
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { registerAuditKeyIds } from './helpers/gatewayProcess';

jest.setTimeout(60_000);

const SERVER_JS = process.env['PACTRA_SERVER_JS'] ?? join(__dirname, '..', 'dist', 'server.js');
const DIST_DIR = join(SERVER_JS, '..');
const FETCH_STUB = join(__dirname, 'fixtures', 'fetchStub.cjs');
const DB_URL = testDatabaseUrl();

// ── Canaries ─────────────────────────────────────────────────────────────────
const C = {
  agentToken:    'agentTOKcanary-7f3a9c1e5b2d4a60-x9q7w5e3',
  approverToken: 'apprTOKcanary-2b8e6d4f0a1c3e57-x9q7w5e3',
  auditKey:      'auditKEYcanary-9d1f3b5a7c2e4068-x9q7w5e3',
  payloadKeyHex: 'c0ffee11' + 'deadbeef'.repeat(7),
  redactionKey:  'redactKEYcanary-4e6a8c0b2d1f3a59-x9q7w5e3',
  slackSecret:   'slackSIGcanary-1a3c5e7b9d0f2468-x9q7w5e3',
  slackBot:      'xoxb-slackBOTcanary-8b6d4f2a0c1e-x9q7w5e3',
  githubToken:   'ghp_GHTOKcanary5c7e9a1b3d2f4068-x9q7w5e3',
  dbPassword:    'dbPWcanary-3f5b7d9a1c0e2468-x9q7w5e3',
  payloadText:   'PAYLOADcanary-6a4c2e0b8d1f3579-x9q7w5e3',
  wrongToken:    'wrongTOKcanary-0e2c4a6b8d1f3579-x9q7w5e3',
  cookie:        'COOKIEcanary-5d7f9b1a3c0e2468-x9q7w5e3',
  query:         'QUERYcanary-8a6c4e2b0d1f3579-x9q7w5e3',
  upstream:      'UPSTREAMcanary-1b3d5f7a9c0e2468-x9q7w5e3',
};

const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const RECEIPT_KEY = Buffer.from(privateKey as unknown as ArrayBuffer).toString('base64url');

const AGENT_ID = 'agent-logcheck';
const APPROVER_ID = 'approver-logcheck';
const SLACK_USER = 'ULOGCHECK1';

// ── Output capture ───────────────────────────────────────────────────────────
let stdout = '';
let stderr = '';
let child: ChildProcess | undefined;
let exitCode: number | null = null;
let base = '';
let tmp = '';
let stubLog = '';
let admin: Pool;
const statuses = new Set<number>();
const requestIds: string[] = [];

/** Names of the canaries found in `out`, raw, JSON-escaped or URL-encoded. Never their values. */
function leakedCanaries(out: string): string[] {
  const all: Record<string, string> = { ...C, receiptKey: RECEIPT_KEY };
  return Object.entries(all)
    .filter(([, v]) => [v, JSON.stringify(v).slice(1, -1), encodeURIComponent(v)].some(f => out.includes(f)))
    .map(([k]) => k);
}

function stdoutLines(): Array<Record<string, unknown>> {
  return stdout.split('\n').filter(l => l.trim()).map(l => JSON.parse(l) as Record<string, unknown>);
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => (addr && typeof addr === 'object' ? resolve(addr.port) : reject(new Error('no port'))));
    });
  });
}

async function waitFor(what: string, cond: () => boolean | Promise<boolean>, ms = 20_000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${what}`);
}

function stubCalls(): Array<{ host: string; method: string; path: string }> {
  if (!existsSync(stubLog)) return [];
  return readFileSync(stubLog, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l) as { host: string; method: string; path: string });
}

async function call(method: string, path: string, opts: { token?: string; body?: string | object; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
  let body: string | undefined;
  if (opts.body !== undefined) {
    body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
    headers['Content-Type'] ??= 'application/json';
  }
  const res = await fetch(base + path, { method, headers, body });
  const text = await res.text();
  statuses.add(res.status);
  const id = res.headers.get('x-request-id');
  if (id && path !== '/health') requestIds.push(id); // /health is not logged
  let json: Record<string, unknown> = {};
  try { json = JSON.parse(text) as Record<string, unknown>; } catch { /* not JSON */ }
  return { status: res.status, json, requestId: id };
}

function slackRequest(correlationId: string, action: 'approve' | 'reject', secret = C.slackSecret) {
  const payload = { type: 'block_actions', user: { id: SLACK_USER }, actions: [{ action_id: action, value: correlationId }], message: { ts: '1700000000.000100' } };
  const body = `payload=${encodeURIComponent(JSON.stringify(payload))}`;
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = `v0=${createHmac('sha256', secret).update(`v0:${ts}:${body}`).digest('hex')}`;
  return { body, headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'x-slack-request-timestamp': ts, 'x-slack-signature': sig } };
}

function proposePr(key: string, repo: 'ok' | 'boom') {
  return call('POST', '/actions', {
    token: C.agentToken,
    body: { idempotency_key: key, tool_name: 'create_pull_request',
      payload: { owner: 'octo', repo, title: `t ${C.payloadText}`, body: `b ${C.payloadText}`, head: 'feature', base: 'main' } },
  });
}

// ── Database changes (each undone) ───────────────────────────────────────────
let insertGrantees: string[] = [];

async function restoreDb(): Promise<void> {
  await admin.query('ALTER ROLE agentgate_app LOGIN');
  for (const g of insertGrantees) await admin.query(`GRANT INSERT ON action_runs TO ${g}`);
}

// ── Lifecycle ────────────────────────────────────────────────────────────────
beforeAll(async () => {
  if (!existsSync(SERVER_JS)) throw new Error(`built server not found at ${SERVER_JS}; run npm run build first`);
  admin = new Pool({ connectionString: DB_URL, max: 2 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${C.dbPassword}'`);
  const { rows } = await admin.query<{ grantee: string }>(
    `SELECT DISTINCT grantee FROM information_schema.role_table_grants
      WHERE table_schema = 'public' AND table_name = 'action_runs' AND privilege_type = 'INSERT'
        AND grantee IN ('agentgate_app', 'gateway_role')`,
  );
  insertGrantees = rows.map(r => r.grantee).filter(g => /^[a-z_]{1,63}$/.test(g));
  expect(insertGrantees.length).toBeGreaterThan(0);

  tmp = mkdtempSync(join(tmpdir(), 'pactra-logcheck-'));
  stubLog = join(tmp, 'fetch-calls.jsonl');
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok', 'octo/boom'];
  const catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));

  const u = new URL(DB_URL);
  const appUrl = `postgres://agentgate_app:${encodeURIComponent(C.dbPassword)}@${u.host}${u.pathname}`;
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;

  const env: NodeJS.ProcessEnv = {
    PATH: process.env['PATH'],
    HOST: '127.0.0.1', PORT: String(port), LOG_LEVEL: 'trace',
    DATABASE_URL: appUrl, CATALOG_PATH: catalogPath,
    AGENT_ID, AGENT_TOKEN: C.agentToken, APPROVER_ID, APPROVER_TOKEN: C.approverToken,
    AUDIT_HMAC_KEYS: `k1:${C.auditKey}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${C.payloadKeyHex}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: C.redactionKey,
    RECEIPT_SIGNING_KEYS: `rk1:${RECEIPT_KEY}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    EXECUTOR_ENABLED: 'true', GITHUB_TOKEN: C.githubToken, EXECUTOR_POLL_MS: '500',
    SLACK_CONNECTOR_ENABLED: 'true', SLACK_SIGNING_SECRET: C.slackSecret, SLACK_BOT_TOKEN: C.slackBot,
    SLACK_NOTIFICATION_CHANNEL_ID: 'CLOGCHECK1', SLACK_APPROVER_MAP: `${SLACK_USER}:${APPROVER_ID}`,
    EXPIRY_SWEEP_INTERVAL_MS: '1000', TTL_DEFAULT_SECONDS: '8',
    AUTH_FAIL_BURST: '3', AUTH_FAIL_PER_MIN: '1',
    FETCH_STUB_CANARY: C.upstream, FETCH_STUB_LOG: stubLog,
  };
  await registerAuditKeyIds(env); // migration 029: the gateway starts only with its key ids registered
  child = spawn(process.execPath, ['--require', FETCH_STUB, SERVER_JS], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout!.setEncoding('utf8').on('data', (d: string) => { stdout += d; });
  child.stderr!.setEncoding('utf8').on('data', (d: string) => { stderr += d; });
  child.on('exit', code => { exitCode = code; });
  await waitFor('gateway to listen', async () => {
    if (exitCode !== null) return true;
    try { return (await fetch(`${base}/health`)).ok; } catch { return false; }
  });
  if (exitCode !== null) {
    const last = stdout.trim().split('\n').pop() ?? '';
    throw new Error(`gateway exited during start (code ${exitCode}); last line: ${last.slice(0, 600)}; stderr bytes: ${stderr.length}`);
  }
});

afterAll(async () => {
  if (child && exitCode === null) {
    child.kill('SIGKILL');
    await new Promise(r => setTimeout(r, 200));
  }
  if (admin) {
    try { await restoreDb(); } finally { await admin.end(); }
  }
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

// ── Paths ────────────────────────────────────────────────────────────────────
describe('built gateway: output never contains secrets or payload text', () => {
  let pendingId = '';

  it('success paths, executor (GitHub) and request IDs', async () => {
    expect((await call('GET', '/health')).status).toBe(200);
    const cat = await call('GET', '/catalog', { token: C.agentToken, headers: { Cookie: `sid=${C.cookie}`, 'X-Request-Id': 'client-trace-1' } });
    expect(cat.status).toBe(200);
    const read = await call('POST', `/actions?note=${C.query}`, {
      token: C.agentToken,
      body: { idempotency_key: 'lc-read-1', tool_name: 'get_issue', payload: { owner: 'octo', repo: 'ok', number: 1 } },
    });
    expect(read.status).toBe(200);
    await waitFor('executor GitHub GET', () => stubCalls().some(c => c.host === 'api.github.com' && c.method === 'GET'));

    const line = stdoutLines().find(l => l['req_id'] === cat.requestId);
    expect(line).toMatchObject({ msg: 'request completed', client_request_id: 'client-trace-1', actor_id: AGENT_ID, role: 'agent' });
  });

  it('Slack notify, approver detail, Slack approve, executor failure upstream', async () => {
    const pr = await proposePr('lc-pr-boom', 'boom');
    expect(pr.status).toBe(202);
    const correlationId = pr.json['correlation_id'] as string;
    await waitFor('Slack postMessage', () => stubCalls().some(c => c.path === '/api/chat.postMessage'));

    const detail = await call('GET', `/approval/${correlationId}/detail`, { token: C.approverToken });
    expect(detail.status).toBe(200);
    expect(JSON.stringify(detail.json)).toContain(C.payloadText); // the response has it; logs must not

    const s = slackRequest(correlationId, 'approve');
    const slack = await call('POST', '/slack/interactive', { body: s.body, headers: s.headers });
    expect(slack.status).toBe(200);
    await waitFor('Slack chat.update', () => stubCalls().some(c => c.path === '/api/chat.update'));
    await waitFor('executor GitHub POST', () => stubCalls().some(c => c.host === 'api.github.com' && c.method === 'POST'));
    await waitFor('run to fail', async () => {
      const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE correlation_id = $1', [correlationId]);
      return rows[0]?.current_state === 'failed';
    });

    const bad = slackRequest(correlationId, 'approve', 'not-the-secret');
    expect((await call('POST', '/slack/interactive', { body: bad.body, headers: bad.headers })).status).toBe(401);

    // Left pending: the sweeper expires it (TTL_DEFAULT_SECONDS=8).
    const pending = await proposePr('lc-pr-expire', 'ok');
    expect(pending.status).toBe(202);
    pendingId = pending.json['correlation_id'] as string;
  });

  it('401, 403, 400, 404, 413', async () => {
    expect((await call('POST', `/actions?token=${C.query}`, { token: C.wrongToken, body: { payload: C.payloadText }, headers: { Cookie: `sid=${C.cookie}` } })).status).toBe(401);
    expect((await call('GET', '/runs', { token: C.agentToken })).status).toBe(403);
    expect((await call('POST', '/actions', { token: C.agentToken, body: `{"idempotency_key":"x","payload":"${C.payloadText}` })).status).toBe(400);
    // A payload that fails the tool schema is recorded as blocked (200), with the text in it.
    const invalid = await call('POST', '/actions', { token: C.agentToken, body: { idempotency_key: 'lc-bad-1', tool_name: 'create_pull_request', payload: { owner: 'octo', repo: 'ok', extra: C.payloadText } } });
    expect(invalid.json['status']).toBe('blocked');
    expect((await call('POST', '/actions', { token: C.agentToken, body: { idempotency_key: 'lc-bad-2', tool_name: `no such tool ${C.payloadText}`, payload: {} } })).status).toBe(400);
    expect((await call('GET', `/nope?secret=${C.query}`, { token: C.agentToken })).status).toBe(404);
    expect((await call('POST', '/actions', { token: C.agentToken, body: { idempotency_key: 'lc-big', payload: { t: C.payloadText.repeat(12_000) } } })).status).toBe(413);
  });

  it('500: the app role loses INSERT on action_runs', async () => {
    try {
      for (const g of insertGrantees) await admin.query(`REVOKE INSERT ON action_runs FROM ${g}`);
      const r = await proposePr('lc-500', 'ok');
      expect(r.status).toBe(500);
      expect(r.json).toEqual({ error: 'internal' });
    } finally {
      for (const g of insertGrantees) await admin.query(`GRANT INSERT ON action_runs TO ${g}`);
    }
  });

  it('503: a lock held past lock_timeout; the sweeper hits it too', async () => {
    const holder = await admin.connect();
    try {
      await holder.query('BEGIN');
      await holder.query('LOCK TABLE action_runs IN ACCESS EXCLUSIVE MODE');
      const r = await proposePr('lc-503', 'ok');
      expect(r.status).toBe(503);
      await waitFor('sweeper to report the database unavailable', () => stdout.includes('sweeper step failed'), 20_000);
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
  });

  it('sweeper expires the pending run', async () => {
    await waitFor('pending run to expire', async () => {
      const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE correlation_id = $1', [pendingId]);
      return rows[0]?.current_state === 'expired';
    }, 30_000);
    await waitFor('a sweep cycle line', () => stdout.includes('"step":"sweep_cycle"'));
  });

  it('429: auth failures from one address', async () => {
    let last = 0;
    for (let i = 0; i < 6 && last !== 429; i++) {
      last = (await call('POST', '/actions', { token: C.wrongToken, body: {} })).status;
    }
    expect(last).toBe(429);
  });

  // Last, because it can end the process. Terminating the app role's backends
  // can hit a pg client the gateway has checked out without an 'error'
  // listener; pg then throws "Connection terminated unexpectedly" as an
  // uncaught exception (the same happens on main). Either outcome is checked:
  // the gateway answers >= 500 and recovers, or it exits 1 through the fatal
  // handler with one JSON line and nothing on stderr.
  let crashedOnTerminate = false;
  it('connection failures: NOLOGIN and terminated backends', async () => {
    try {
      await admin.query('ALTER ROLE agentgate_app NOLOGIN');
      await admin.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'agentgate_app'`);
      const r = await proposePr('lc-nologin', 'ok').catch(() => ({ status: -1 }));
      await new Promise(res => setTimeout(res, 500));
      crashedOnTerminate = exitCode !== null;
      if (!crashedOnTerminate) expect(r.status).toBeGreaterThanOrEqual(500);
    } finally {
      await admin.query('ALTER ROLE agentgate_app LOGIN');
    }
    if (crashedOnTerminate) {
      expect(exitCode).toBe(1);
      const fatal = stdoutLines().filter(l => l['level'] === 60);
      expect(fatal).toHaveLength(1);
      expect(fatal[0]).toMatchObject({ msg: 'uncaught exception; exiting', origin: 'uncaughtException' });
    } else {
      await waitFor('recovery', async () => (await call('GET', '/catalog', { token: C.agentToken })).status === 200);
    }
  });

  it('shuts down cleanly on SIGTERM (if still running)', async () => {
    if (crashedOnTerminate) return;
    child!.kill('SIGTERM');
    await waitFor('exit', () => exitCode !== null);
    expect(exitCode).toBe(0);
  });

  it('every path above ran', () => {
    for (const s of [200, 202, 400, 401, 403, 404, 413, 429, 500, 503]) expect(statuses).toContain(s);
    const logged = new Set(stdoutLines().map(l => (l['res'] as { status?: number } | undefined)?.status).filter(Boolean));
    for (const s of [200, 202, 400, 401, 403, 404, 413, 429, 500, 503]) expect(logged).toContain(s);
    // Every response's X-Request-Id is the req_id of exactly one request line.
    const reqIds = stdoutLines().filter(l => l['req']).map(l => l['req_id']);
    for (const id of requestIds) expect(reqIds.filter(r => r === id)).toHaveLength(1);
  });

  it('stdout is JSON lines only and stderr is empty', () => {
    expect(stderr).toBe('');
    expect(() => stdoutLines()).not.toThrow();
  });

  it('no secret, token, key, password or payload text in any output', () => {
    const out = stdout + stderr;
    expect(leakedCanaries(out)).toEqual([]);
    expect(out).not.toMatch(/bearer/i);
    expect(out).not.toMatch(/authorization/i);
    expect(out).not.toMatch(/cookie/i);
  });
});

// ── Output that bypasses the logger ──────────────────────────────────────────
describe('built gateway process handlers', () => {
  function runNode(script: string) {
    const setup = `const { logger } = require(${JSON.stringify(join(DIST_DIR, 'logger.js'))});
      require(${JSON.stringify(join(DIST_DIR, 'logging', 'process.js'))}).installProcessHandlers(logger);`;
    return spawnSync(process.execPath, ['-e', setup + script], {
      env: { PATH: process.env['PATH'], LOG_LEVEL: 'info' }, encoding: 'utf8', timeout: 10_000,
    });
  }

  it('uncaught exception: one fatal JSON line, nothing on stderr, exit 1', () => {
    const r = runNode(`setTimeout(() => { throw new Error('boom ${C.payloadText}'); }, 0);`);
    expect(r.status).toBe(1);
    expect(r.stderr).toBe('');
    expect(r.stdout).not.toContain(C.payloadText);
    const line = JSON.parse(r.stdout.trim().split('\n').pop()!) as Record<string, unknown>;
    expect(line).toMatchObject({ level: 60, msg: 'uncaught exception; exiting', err: { name: 'Error' } });
  });

  it('unhandled rejection: one fatal JSON line, nothing on stderr, exit 1', () => {
    const r = runNode(`Promise.reject(new Error('rejected ${C.payloadText}'));`);
    expect(r.status).toBe(1);
    expect(r.stderr).toBe('');
    expect(r.stdout).not.toContain(C.payloadText);
    expect(JSON.parse(r.stdout.trim().split('\n').pop()!)).toMatchObject({ level: 60, msg: 'unhandled promise rejection; exiting' });
  });

  it('process warning: logged by name and code, Node prints nothing', () => {
    const r = runNode(`process.emitWarning('warning ${C.payloadText}', { type: 'CustomWarning', code: 'PACTRA_TEST' });`);
    expect(r.status).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.stdout).not.toContain(C.payloadText);
    expect(JSON.parse(r.stdout.trim())).toMatchObject({ level: 40, msg: 'process warning', err: { name: 'CustomWarning', code: 'PACTRA_TEST' } });
  });

  it('error after headers were sent: logged on the request line, connection closed, no stderr', async () => {
    const port = await freePort();
    const script = `
      const express = require('express');
      const { errorMiddleware } = require(${JSON.stringify(join(DIST_DIR, 'app.js'))});
      const { requestId, httpLogger } = require(${JSON.stringify(join(DIST_DIR, 'logging', 'http.js'))});
      const app = express();
      app.use(requestId()); app.use(httpLogger(logger));
      app.get('/s', (req, res, next) => { res.write('partial'); next(new Error('mid-stream ${C.payloadText}')); });
      app.use(errorMiddleware);
      const srv = app.listen(${port}, '127.0.0.1', async () => {
        try { await (await fetch('http://127.0.0.1:${port}/s')).text(); } catch {}
        setTimeout(() => srv.close(), 100);
      });`;
    const r = spawnSync(process.execPath, ['-e',
      `const { logger } = require(${JSON.stringify(join(DIST_DIR, 'logger.js'))});` + script,
    ], { env: { PATH: process.env['PATH'], LOG_LEVEL: 'info' }, encoding: 'utf8', timeout: 10_000, cwd: join(__dirname, '..') });
    expect(r.stderr).toBe('');
    expect(r.stdout).not.toContain(C.payloadText);
    const lines = r.stdout.trim().split('\n').map(l => JSON.parse(l) as Record<string, unknown>);
    expect(lines.filter(l => l['level'] === 50)).toHaveLength(1);
  });
});
