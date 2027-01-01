/**
 * Requests whose client hangs up while they wait for the byte budget, over real connections:
 * a GET gives up its place and loads nothing more; whatever writes, or is shared with another
 * request, goes on (src/db/readAbort.ts). Each test takes the whole budget, so a request's
 * next load has to wait.
 */
import { get as httpGet, request as httpRequest, type ClientRequest, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { hookedPool, type HookedPool } from './helpers/hookedPool';
import { clearLogs, logs } from './helpers/logCapture';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp, type AppBundle } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import { byteBudget_TEST_ONLY } from '../src/db/byteBudget';
import { withReadSignal } from '../src/db/readAbort';
import { EVENT_READ_BUDGET_BYTES } from '../src/db/sizeLimits';
import { ProposalVerdicts } from '../src/audit/proposals';
import { RunIndex } from '../src/runIndex';

jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));
jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'abandoned-app-pw-not-a-secret';
const APPROVER_TOKEN = 'abandoned-approver-token-32-chars!!';
/** More pending junk than the list's first step checks, so counting it needs loads of its own. */
const JUNK = 700;

const { bytes, loaders } = byteBudget_TEST_ONLY;
const isCount = (sql: string) => sql.includes('unnest($1::text[]) AS s(state)');
const isEventLoad = (sql: string) => sql.endsWith('FROM public.audit_events WHERE seq_no = ANY($1::bigint[])');

let admin: Pool;
let h: HookedPool;
let config: GatewayConfig;
let bundle: AppBundle;
let server: Server;
let hook: (sql: string) => Promise<void> | void = () => undefined;
let removed = 0;
let release: (() => void) | null = null;

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));
async function until(what: string, cond: () => boolean | Promise<boolean>): Promise<void> {
  for (const end = Date.now() + 20_000; !(await cond());) {
    if (Date.now() > end) throw new Error(`timed out waiting: ${what}`);
    await sleep(5);
  }
}
async function quiet(): Promise<void> {
  for (let n = -1; n !== h.sent.length || h.inFlight() > 0;) { n = h.sent.length; await sleep(150); }
}
const takeBudget = async () => { release = await bytes.acquire(EVENT_READ_BUDGET_BYTES); };
const giveBudget = () => { release?.(); release = null; };

interface Call { req: ClientRequest; done: Promise<{ status: number; body: Record<string, unknown> } | 'hung up'> }
function call(method: 'GET' | 'POST', path: string, body?: unknown): Call {
  const opts = {
    port: (server.address() as AddressInfo).port, host: '127.0.0.1', path, method, agent: false,
    headers: { Authorization: `Bearer ${APPROVER_TOKEN}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
  };
  const req = method === 'GET' ? httpGet(opts) : httpRequest(opts);
  const done = new Promise<{ status: number; body: Record<string, unknown> } | 'hung up'>(resolve => {
    req.on('error', () => resolve('hung up'));
    req.on('response', res => {
      let s = '';
      res.on('data', d => { s += d; });
      res.on('end', () => resolve({ status: res.statusCode!, body: JSON.parse(s) as Record<string, unknown> }));
      res.on('error', () => resolve('hung up'));
    });
  });
  if (body !== undefined) req.end(JSON.stringify(body));
  return { req, done };
}
const hungUp = (path: string) => logs().filter(l => l['aborted'] === true && JSON.stringify(l['req']).includes(path));
async function hangUp(c: Call, path: string): Promise<void> {
  c.req.destroy();
  expect(await c.done).toBe('hung up');
  await until('the gateway notices', () => hungUp(path).length > 0);
}
const events = async (run: SeededRun, type: string) => (await admin.query<{ n: number }>(
  'SELECT count(*)::int AS n FROM audit_events WHERE action_run_id = $1 AND event_type = $2', [run.id, type])).rows[0]!.n;
const seed = (state: 'pending_approval' | 'blocked' | 'rejected') =>
  seedRun(admin, config, { state, actorId: 'abandoned-agent', approvedBy: 'other-approver', ttlSeconds: 86_400 });

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'abandoned-agent', AGENT_TOKEN: 'abandoned-agent-token-that-is-32-ch!',
    APPROVER_ID: 'abandoned-approver', APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:abandoned-audit-key-that-is-32-ch!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'abandoned-redaction-key-32-chars!!', EXECUTOR_ENABLED: 'false',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  h = hookedPool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 8 }, sql => hook(sql));
  h.pool.on('remove', () => { removed++; });
  bundle = createApp(config, h.pool, loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog);
  server = bundle.listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
});
beforeEach(() => { clearLogs(); h.sent.length = 0; removed = 0; });
afterEach(async () => {
  hook = () => undefined;
  giveBudget();
  await quiet();
  // Whatever happened, everything was given back, no connection was thrown away, and it is no server error
  // (the alerts about the junk this file writes are security ones, and right).
  expect([bytes.held, bytes.waiting, loaders.held, loaders.waiting, removed]).toEqual([0, 0, 0, 0, 0]);
  expect(logs().filter(l => Number(l['level']) >= 50 && l['security'] !== true)).toEqual([]);
});
afterAll(async () => {
  bundle?.stop();
  await new Promise(r => (server ? server.close(r) : r(undefined)));
  await h?.pool.end();
  await admin?.end();
});

it('a hidden count two clients wait for is finished for the one that stays', async () => {
  await seed('pending_approval');
  await seed('pending_approval');
  const junk = await junkRuns(h.pool, JUNK, { state: 'pending_approval' });
  await junkEvents(h.pool, junk.map(r => junkProposal(r)));
  h.sent.length = 0;

  let counting = 0;
  let open: () => void = () => undefined;
  const held = new Promise<void>(r => { open = r; });
  hook = sql => (isCount(sql) ? (counting++, held) : undefined);
  const first = call('GET', '/runs?state=pending_approval&limit=1&who=first');
  await until('the count starts', () => counting === 1);
  const second = call('GET', '/runs?state=pending_approval&limit=1&sort=created_at_asc');
  // The second has walked its page too and waits for the same count.
  await until('the second has its page', () => h.sent.filter(s => s.includes('AS us FROM (')).length === 2);
  await quietButHeld();
  await hangUp(first, '/runs');
  const before = h.sent.length;
  open();
  const res = await second.done;
  expect(res).toMatchObject({ status: 200, body: { unverified_hidden: JUNK, unverified_hidden_exact: true } });
  expect(counting).toBe(1);
  expect(h.sent.slice(before).filter(isEventLoad).length).toBeGreaterThan(0); // the count loaded events after the first client left
});
/** Until only the held count is unanswered. */
async function quietButHeld(): Promise<void> {
  for (let n = -1; n !== h.sent.length || h.inFlight() > 1;) { n = h.sent.length; await sleep(100); }
}

it('a list request: leaves the queue, loads nothing, and the next client is served', async () => {
  await seed('blocked');
  await seed('blocked');
  await takeBudget();
  const gone = call('GET', '/runs?state=blocked');
  await until('the first waits', () => bytes.waiting === 1);
  const stays = call('GET', '/runs?state=blocked');
  await until('the second waits', () => bytes.waiting === 2);
  await hangUp(gone, '/runs');
  await until('the first has left the queue', () => bytes.waiting === 1 && loaders.held === 1);
  // Alone, the second can only be held up by the budget.
  const sent = h.sent.length;
  await sleep(100);
  expect(h.sent.length).toBe(sent);
  expect(h.sent.filter(isEventLoad)).toEqual([]);
  giveBudget();
  const res = await stays.done;
  expect(res).toMatchObject({ status: 200 });
  expect(res).toHaveProperty('body.runs.length', 2);
  expect(hungUp('/runs')).toEqual([expect.objectContaining({ level: 30, aborted: true })]);
});

it('a list request alone: nothing is sent after its client has gone', async () => {
  await seed('rejected');
  await takeBudget();
  const gone = call('GET', '/runs?state=rejected');
  await until('it waits', () => bytes.waiting === 1);
  const sent = h.sent.length;
  await hangUp(gone, '/runs');
  await until('it has left', () => bytes.waiting === 0 && loaders.held === 0);
  giveBudget();
  await quiet();
  expect(h.sent.slice(sent)).toEqual([]);
});

it('an evidence export: given up, and not recorded as made', async () => {
  const run = await seed('blocked');
  await takeBudget();
  const path = `/actions/${run.correlationId}/evidence`;
  const gone = call('GET', path);
  await until('it waits', () => bytes.waiting === 1);
  await hangUp(gone, path);
  await until('it has left', () => bytes.waiting === 0);
  giveBudget();
  await quiet();
  expect(await events(run, 'evidence_exported')).toBe(0);
});

it('the detail view (a GET that writes): finished, and recorded', async () => {
  const run = await seed('pending_approval');
  await takeBudget();
  const path = `/approval/${run.correlationId}/detail`;
  const gone = call('GET', path);
  await until('it waits', () => bytes.waiting === 1);
  await hangUp(gone, path);
  expect(bytes.waiting).toBe(1);
  giveBudget();
  await until('detail_viewed is written', async () => await events(run, 'detail_viewed') === 1);
});

it('an approval: finished', async () => {
  const run = await seed('pending_approval');
  await takeBudget();
  const path = `/approval/${run.correlationId}/approve`;
  const gone = call('POST', path, { binding_hash: run.hash });
  await until('it waits', () => bytes.waiting === 1);
  await hangUp(gone, path);
  expect(bytes.waiting).toBe(1);
  giveBudget();
  await until('the run is approved', async () => await events(run, 'approved') === 1);
});

it('the run index, caught up by a request whose client has gone', async () => {
  const idx = new RunIndex(h.pool, {
    keys: config.auditHmacKeys, warnEntries: 100_000, verdicts: new ProposalVerdicts(),
    refreshMs: 3_600_000, followIntervalMs: 3_600_000, reconcileIntervalMs: 3_600_000,
  });
  try {
    idx.start();
    await until('the index is built', () => idx.indexState === 'ready');
    const run = await seed('pending_approval');
    await withReadSignal(AbortSignal.abort(), () => idx.catchUp(0));
    expect(idx.store.hint(run.id)?.state).toBe('pending_approval');
  } finally { await idx.stop(); }
});
