/**
 * The run index (src/runIndex), in process, against the test database.
 *
 * On 757b099 the executor, the three sweeper jobs and GET
 * /runs?state=pending_approval walked action_runs (WALK_MAX = 200,000 rows per
 * walk), so 200k junk rows from the database login hid every genuine run from
 * them. The index serves them instead; it is only a hint: each path selects runs
 * by the row's state in SQL and proves them in full, so a row the login moved is
 * handled as before (once a row read has seen it).
 */
import { join } from 'node:path';
import { Client, Pool, type PoolConfig } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import { claimAndRun, eligibleRuns, type ExecutorConfig } from '../src/executor/worker';
import { sweepExpiredApprovals, sweepNeverClaimed, sweepStaleExecuting } from '../src/sweeper';
import { walkVerified, WALK_MAX } from '../src/audit/proposals';
import { applyEventTx } from '../src/state-machine/repository';
import { RunIndex } from '../src/runIndex';
import { setLocalEventSink } from '../src/runIndex/localEvents';
import type { GitHubConnector } from '../src/connectors/types';
import { logger } from '../src/logger';
import { ProposalVerdicts } from '../src/audit/proposals';
import { HIDDEN_COUNT_CAP_OVER_HINTED, resetHiddenCounts_TEST_ONLY } from '../src/routes/runs';

jest.setTimeout(600_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'index-app-pw-not-a-secret';
const AGENT = 'index-agent';
const APPROVER = 'index-approver';
const APPROVER_TOKEN = 'index-approver-token-that-is-32-ch!';

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;
const indexes: RunIndex[] = [];

function loadTestConfig(over: Record<string, string> = {}): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: AGENT, AGENT_TOKEN: 'index-agent-token-that-is-32-chars!',
    APPROVER_ID: APPROVER, APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:index-audit-key-that-is-32-chars-ok',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'index-redaction-key-that-32-chars!', EXECUTOR_ENABLED: 'false', EXECUTING_STALE_SECONDS: '30',
    ...over,
  });
  delete process.env['IDENTITY_TABLE_MODE'];
  try { return loadConfig(); } finally { process.env = saved; }
}

function execConfig(runIndex?: RunIndex): ExecutorConfig & { runIndex?: RunIndex } {
  return {
    payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
    approverId: config.approverId, executionWindowSecs: config.executionWindowSecs,
    ...(runIndex ? { runIndex } : {}),
  };
}

const connector: GitHubConnector = { call: async () => ({ ok: true, data: { ok: 1 } }) };

/** A started index on the login's pool (as the gateway runs it). */
async function startIndex(opts: Partial<ConstructorParameters<typeof RunIndex>[1]> = {}, wait = true): Promise<RunIndex> {
  const idx = new RunIndex(app, { keys: config.auditHmacKeys, warnEntries: 100_000, refreshMs: 1000, ...opts });
  idx.start();
  indexes.push(idx);
  if (wait) await until(() => idx.indexState === 'ready', 300_000);
  return idx;
}

async function until(cond: () => boolean | Promise<boolean>, ms = 30_000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await cond())) {
    if (Date.now() > end) throw new Error('timed out');
    await new Promise(r => setTimeout(r, 50));
  }
}

async function stopIndexes(): Promise<void> {
  for (const i of indexes.splice(0)) await i.stop();
  setLocalEventSink(null);
}

const genuineRun = (state: Parameters<typeof seedRun>[2]['state'], extra: Partial<Parameters<typeof seedRun>[2]> = {}) =>
  seedRun(admin, config, {
    state, toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER,
    payload: { q: Math.floor(Math.random() * 1e9) }, ...extra,
  });

/** As the database owner, past every trigger (session_replication_role = replica), on one connection. */
async function asOwner(fn: (q: (sql: string, params?: unknown[]) => Promise<unknown>) => Promise<void>): Promise<void> {
  const c = await admin.connect();
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL session_replication_role = replica');
    await fn((sql, params) => c.query(sql, params));
    await c.query('COMMIT');
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

const stateOf = async (id: string) =>
  (await admin.query<{ s: string }>('SELECT current_state AS s FROM action_runs WHERE id = $1', [id])).rows[0]?.s;
const lastReason = async (id: string) =>
  (await admin.query<{ r: string | null }>(
    `SELECT metadata->>'reason' AS r FROM audit_events WHERE action_run_id = $1 AND metadata ? 'to' ORDER BY seq_no DESC LIMIT 1`, [id])).rows[0]?.r;

/** Runs the executor until it finds nothing, on these runs only. */
async function execute(only: string[], cfg: ExecutorConfig): Promise<void> {
  const { rows } = await admin.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE current_state IN ('approved', 'executing') AND NOT (id = ANY($1::uuid[]))`, [only]);
  while (await claimAndRun(app, cfg, catalog, connector, rows.map(r => r.id))) { /* until empty */ }
}

function http(runIndex?: RunIndex, opts: { queueRetries?: number } = {}) {
  // A loaded catalog version, so /ready answers 200 (the gateway sets it at startup).
  return createApp({ ...config, catalogVersion: 'cat-v1' }, app, catalog, undefined, undefined, undefined, { ...(runIndex ? { runIndex } : {}), ...opts });
}

async function list(a: ReturnType<typeof http>, q: string): Promise<{ status: number; body: Record<string, unknown> & { runs: Array<Record<string, unknown>> } }> {
  resetHiddenCounts_TEST_ONLY();
  const res = await request(a).get(`/runs?${q}`).set('Authorization', `Bearer ${APPROVER_TOKEN}`);
  return { status: res.status, body: res.body };
}

/** The login moves a run's row (legal transitions only, no audit event): as junkRuns does. */
const MOVE: Record<string, Array<{ to: string; set?: string }>> = {
  pending_approval: [{ to: 'pending_approval' }],
  approved: [{ to: 'pending_approval' }, { to: 'approved', set: `, approved_by = 'login-approver'` }],
  executing: [{ to: 'pending_approval' }, { to: 'approved', set: `, approved_by = 'login-approver'` }, { to: 'executing' }],
  outcome_unknown: [{ to: 'pending_approval' }, { to: 'approved', set: `, approved_by = 'login-approver'` }, { to: 'executing' },
    { to: 'executing', set: ', execution_claimed_at = clock_timestamp()' }, { to: 'outcome_unknown' }],
  executed: [{ to: 'pending_approval' }, { to: 'approved', set: `, approved_by = 'login-approver'` }, { to: 'executing' }, { to: 'executed' }],
  failed: [{ to: 'pending_approval' }, { to: 'failed' }],
  blocked: [{ to: 'blocked' }],
  rejected: [{ to: 'pending_approval' }, { to: 'rejected' }],
  expired: [{ to: 'pending_approval' }, { to: 'expired' }],
};
async function loginMove(id: string, to: string): Promise<void> {
  for (const step of MOVE[to] ?? []) {
    await app.query(`UPDATE action_runs SET current_state = $2${step.set ?? ''} WHERE id = $1`, [id, step.to]);
  }
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 6 });
  config = loadTestConfig();
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
});

afterAll(async () => {
  await stopIndexes();
  await app?.end();
  await admin?.end();
});

async function freshDb(): Promise<void> {
  await stopIndexes();
  await app?.end();
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 8 });
}

// ── More junk than a walk reads ─────────────────────────────────────────────

describe(`more than WALK_MAX (${WALK_MAX}) junk rows`, () => {
  let pendingG: SeededRun[];
  let approvedG: SeededRun;
  let expiringG: SeededRun;
  let idx: RunIndex;

  beforeAll(async () => {
    await freshDb();
    // Junk first (older): pending, approved and executing rows ahead of every genuine one.
    // With ids the login picked to sort first (the walk goes in id order).
    await junkRuns(app, WALK_MAX + 10_000, { state: 'pending_approval', idPrefix: '00000001' });
    await junkRuns(app, WALK_MAX + 10_000, { state: 'approved', idPrefix: '00000002' });
    await junkRuns(app, 20_000, { state: 'executing', idPrefix: '00000003' });
    pendingG = [await genuineRun('pending_approval'), await genuineRun('pending_approval')];
    approvedG = await genuineRun('approved');
    expiringG = await genuineRun('pending_approval', { ttlSeconds: -1 });
    idx = await startIndex();
  });
  afterAll(stopIndexes);

  it('the walk (as on 757b099) finds none of the genuine runs', async () => {
    const pending = await walkVerified(app, config.auditHmacKeys, 'pending_approval', '', [], 25, { site: 'test' });
    for (const r of [...pendingG, expiringG]) expect(pending).not.toContain(r.id);
    const approved = await walkVerified(app, config.auditHmacKeys, 'approved', '', [], 25, { site: 'test' });
    expect(approved).not.toContain(approvedG.id);
  });

  it('GET /runs?state=pending_approval: the genuine runs are on page 1, the list complete', async () => {
    const { status, body } = await list(http(idx), 'state=pending_approval&limit=25');
    expect(status).toBe(200);
    const ids = body.runs.map(r => r['id']);
    expect(ids).toEqual(expect.arrayContaining(pendingG.map(r => r.id)));
    expect(body.runs.every(r => r['verified'] === true)).toBe(true);
    expect(body['incomplete']).toBe(false);
    expect(body['run_index']).toMatchObject({ state: 'ready' });
    // Far more junk than the cap (entries hinted pending + HIDDEN_COUNT_CAP_OVER_HINTED): a lower bound.
    expect(body['unverified_hidden']).toBe(HIDDEN_COUNT_CAP_OVER_HINTED);
    expect(body['unverified_hidden_exact']).toBe(false);
  });

  it('the executor finds and executes the genuine approved run', async () => {
    const e = await eligibleRuns(app, execConfig(idx), 5);
    expect(e.approved).toContain(approvedG.id);
    await execute([approvedG.id], execConfig(idx));
    expect(await stateOf(approvedG.id)).toBe('executed');
  });

  it('the expiry sweeper expires the genuine expired run', async () => {
    const n = await sweepExpiredApprovals(app, { ...config, runIndex: idx });
    expect(n).toBeGreaterThanOrEqual(1);
    expect(await stateOf(expiringG.id)).toBe('expired');
  });

  it('a stale claimed run becomes outcome_unknown and GET /runs?state=outcome_unknown serves it from the index', async () => {
    const r = await genuineRun('executing', { viaApproval: true });
    await asOwner(q => q(`UPDATE action_runs SET execution_claimed_at = clock_timestamp() - interval '1 hour', updated_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, [r.id]).then(() => undefined));
    await idx.refresh();
    const n = await sweepStaleExecuting(app, { ...config, runIndex: idx });
    expect(n).toBeGreaterThanOrEqual(1);
    expect(await stateOf(r.id)).toBe('outcome_unknown');
    await idx.freshen();
    const { body } = await list(http(idx), 'state=outcome_unknown');
    expect(body.runs.map(x => x['id'])).toContain(r.id);
    expect(body['run_index']).toMatchObject({ state: 'ready' });
  });

  it('a never-claimed stale run is failed by the sweeper', async () => {
    const r = await genuineRun('executing');
    await asOwner(q => q(`UPDATE action_runs SET updated_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, [r.id]).then(() => undefined));
    await idx.refresh();
    expect(await sweepNeverClaimed(app, { ...config, runIndex: idx })).toBeGreaterThanOrEqual(1);
    expect(await stateOf(r.id)).toBe('failed');
  });

  it(`memory: entries are compact (reported by the load suite at 100k)`, () => {
    expect(idx.store.size).toBeLessThan(100);
  });
});

// ── Rows the login moved ────────────────────────────────────────────────────

describe('rows the login moved, in every state, behave as with the walk', () => {
  const STATES = ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown',
    'executed', 'failed', 'blocked', 'rejected', 'expired'] as const;
  const runs = new Map<string, SeededRun>();
  let idx: RunIndex;
  const stale = 30;

  /** What a path would lock: the SQL filters, among `ids`. */
  async function sqlSelect(ids: string[], where: string, params: unknown[] = []): Promise<string[]> {
    const { rows } = await app.query<{ id: string }>(
      `SELECT id FROM action_runs WHERE id = ANY($1::uuid[]) AND ${where} ORDER BY id`, [ids, ...params]);
    return rows.map(r => r.id);
  }
  const ours = () => [...runs.values()].map(r => r.id);
  const PATHS: Array<{ name: string; walkState: string; where: string; idx: () => string[] | Promise<string[]> }> = [
    { name: 'executor (approved)', walkState: 'approved', where: `current_state = 'approved'`, idx: () => idx.executorCandidates().approved },
    { name: 'executor (executing)', walkState: 'executing', where: `current_state = 'executing' AND execution_claimed_at IS NULL`, idx: () => idx.executorCandidates().executing },
    { name: 'expiry sweeper', walkState: 'pending_approval', where: `current_state = 'pending_approval' AND ttl_expires_at <= clock_timestamp()`, idx: () => idx.sweepCandidates('expiry') },
    { name: 'never-claimed sweeper', walkState: 'executing', where: `current_state = 'executing' AND execution_claimed_at IS NULL AND updated_at <= clock_timestamp() - make_interval(secs => ${stale})`, idx: () => idx.sweepCandidates('never_claimed', stale) },
    { name: 'stale sweeper', walkState: 'executing', where: `current_state = 'executing' AND execution_claimed_at IS NOT NULL AND updated_at <= clock_timestamp() - make_interval(secs => ${stale})`, idx: () => idx.sweepCandidates('stale_executing', stale) },
    { name: 'queue (pending)', walkState: 'pending_approval', where: `current_state = 'pending_approval'`, idx: () => idx.store.select('pending_approval') },
    { name: 'queue (outcome_unknown)', walkState: 'outcome_unknown', where: `current_state = 'outcome_unknown'`, idx: () => idx.store.select('outcome_unknown') },
  ];

  beforeAll(async () => {
    await freshDb();
    idx = await startIndex({ refreshMs: 3_600_000 }); // refreshed by hand here
    for (const s of STATES) {
      // Genuine and expired (so the sweeper filters match when the row says so), then moved by the login.
      const r = await genuineRun(s === 'blocked' ? 'proposed' : s === 'proposed' ? 'proposed' : 'pending_approval', { ttlSeconds: -1 });
      if (s !== 'proposed') await loginMove(r.id, s);
      runs.set(s, r);
    }
    // Old enough for the stale filters.
    await asOwner(q => q(`UPDATE action_runs SET updated_at = clock_timestamp() - interval '1 hour' WHERE id = ANY($1::uuid[])`, [ours()]).then(() => undefined));
    await idx.freshen();
    await idx.catchUp(10_000);
  });
  afterAll(stopIndexes);

  it('none is lost from the index by the move (no verified finishing event)', () => {
    for (const s of STATES) expect([s, idx.store.has(runs.get(s)!.id)]).toEqual([s, true]);
  });

  it('after one row refresh every path selects exactly what the walk selects', async () => {
    await idx.refresh();
    for (const p of PATHS) {
      const walked = await walkVerified(app, config.auditHmacKeys, p.walkState, '', [], 10_000, { site: 'test' });
      const byWalk = await sqlSelect(walked.filter(id => ours().includes(id)), p.where);
      const byIndex = await sqlSelect((await p.idx()).filter(id => ours().includes(id)), p.where);
      expect([p.name, byIndex]).toEqual([p.name, byWalk]);
    }
  });

  it('end to end: a genuine pending run the login moved to approved is refused by the proof (AUDIT_PROOF_FAILED), as before', async () => {
    const r = runs.get('approved')!;
    await execute([r.id], execConfig(idx));
    expect(await stateOf(r.id)).toBe('failed');
    expect(await lastReason(r.id)).toBe('AUDIT_PROOF_FAILED');
  });
});

// ── Backlog, this instance and another ──────────────────────────────────────

describe('genuine work during a large follow backlog', () => {
  let a: RunIndex;
  let b: RunIndex;
  beforeAll(async () => {
    await freshDb();
    // Slow followers (about 500 events per second each), so the backlog below is still
    // being followed when the approvals are checked.
    const slow = { followBudgetMs: 20, followSpan: 500, followIntervalMs: 1000 };
    a = await startIndex({ refreshMs: 1000, ...slow });
    // B is another instance: it doesn't see this process's writes except through the database.
    b = new RunIndex(app, { keys: config.auditHmacKeys, warnEntries: 100_000, refreshMs: 1000, ...slow });
    b.start();
    indexes.push(b);
    setLocalEventSink(events => a.noteLocal(events));
    await until(() => b.indexState === 'ready', 60_000);
  });
  afterAll(stopIndexes);

  it('approval to execution within one poll on the same instance, and within one refresh on another, behind 300k junk events', async () => {
    const r1 = await genuineRun('pending_approval');
    const r2 = await genuineRun('pending_approval');
    await a.freshen();
    await until(() => b.store.has(r1.id) && b.store.has(r2.id), 30_000);
    // The backlog: 300k junk proposed events (no key), appended at the chain head.
    const junk = await junkRuns(app, 1000, { state: 'pending_approval' });
    for (let i = 0; i < 300; i++) await junkEvents(app, junk.map(j => junkProposal(j)));

    // Approve both, as this instance does (its own events).
    for (const r of [r1, r2]) {
      const c = await admin.connect();
      try {
        await c.query('BEGIN');
        const res = await applyEventTx(c, r.id, { type: 'approve', approverId: APPROVER, payloadHash: r.hash }, config);
        expect(res.ok).toBe(true);
        await c.query('COMMIT');
      } finally { c.release(); }
    }
    // Same instance: the next poll.
    const t0 = Date.now();
    const e = await eligibleRuns(app, execConfig(a), 5);
    expect(e.approved).toContain(r1.id);
    expect(a.status().behindEvents).toBeGreaterThan(0);
    await execute([r1.id], execConfig(a));
    expect(await stateOf(r1.id)).toBe('executed');
    process.stdout.write(`same instance: approval to execution in ${Date.now() - t0} ms, ${a.status().behindEvents} events behind\n`);

    // Another instance: within one refresh interval (it reads the rows), still behind the backlog.
    const t1 = Date.now();
    await until(async () => (await eligibleRuns(app, execConfig(b), 5)).approved.includes(r2.id), 1000 + 1500);
    expect(b.status().behindEvents).toBeGreaterThan(0);
    await execute([r2.id], execConfig(b));
    expect(await stateOf(r2.id)).toBe('executed');
    process.stdout.write(`other instance: approval seen in ${Date.now() - t1} ms, ${b.status().behindEvents} events behind\n`);
  });

  it('the queue says when it is behind; the hidden count is right all the same (each junk row was checked)', async () => {
    const { body } = await list(http(b), 'state=pending_approval');
    if ((b.status().behindEvents ?? 0) > 0) expect(body['run_index']).toMatchObject({ behind: true });
    // Every row but the junk ones has been approved: 1000 junk rows, none of them inferred.
    expect(body).toMatchObject({ unverified_hidden: 1000, unverified_unchecked: 0, unverified_hidden_exact: true });
  });

  it('the follower works through the backlog in bounded steps', async () => {
    await until(async () => (await b.catchUp(5000)) === true, 300_000);
    expect(b.status().behindEvents).toBe(0);
  });

  it('a rolled-back change is never applied', async () => {
    const r = await genuineRun('pending_approval');
    await a.freshen();
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await applyEventTx(c, r.id, { type: 'approve', approverId: APPROVER, payloadHash: r.hash }, config);
      await c.query('ROLLBACK');
    } finally { c.release(); }
    await genuineRun('pending_approval'); // moves the head past the rolled-back seq
    await a.freshen();
    expect(a.store.hint(r.id)!.state).toBe('pending_approval');
  });
});

// ── Refresh ─────────────────────────────────────────────────────────────────

describe('refresh', () => {
  let idx: RunIndex;
  beforeAll(async () => {
    await freshDb();
    idx = await startIndex({ refreshMs: 3_600_000 });
  });
  afterAll(stopIndexes);

  it('never overwrites a hint changed while its read was running (both orders)', async () => {
    const r = await genuineRun('pending_approval');
    await idx.freshen();
    // Make the refresh's query slow, and approve while it runs: the approval (newer) stays.
    const slow = app.query.bind(app);
    let release!: () => void;
    const gate = new Promise<void>(res => { release = res; });
    const spy = jest.spyOn(app, 'query').mockImplementation((async (text: unknown, params?: unknown) => {
      // The refresh reads the row now (before the approval commits); its result arrives later.
      const res = await slow(text as string, params as unknown[]);
      if (typeof text === 'string' && text.includes('current_state, execution_claimed_at IS NOT NULL AS claimed')) await gate;
      return res;
    }) as never);
    const refreshing = idx.refresh();
    await new Promise(r => setTimeout(r, 300)); // its query has run
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await applyEventTx(c, r.id, { type: 'approve', approverId: APPROVER, payloadHash: r.hash }, config);
      await c.query('COMMIT');
    } finally { c.release(); }
    spy.mockRestore();
    await idx.freshen();               // the change, applied during the read
    expect(idx.store.hint(r.id)!.state).toBe('approved');
    release();
    await refreshing;                  // the older read must not put it back
    expect(idx.store.hint(r.id)!.state).toBe('approved');
    // The other order: the login moves the row after the change; a refresh that begins later sees it.
    await app.query(`UPDATE action_runs SET current_state = 'executing' WHERE id = $1`, [r.id]);
    await idx.refresh();
    expect(idx.store.hint(r.id)!.state).toBe('executing');
  });

  it('a failure keeps the hints and is reported in the status and /ready', async () => {
    const before = idx.store.size;
    const spy = jest.spyOn(app, 'query').mockImplementation((() => Promise.reject(new Error('connection lost'))) as never);
    await idx.refresh();
    spy.mockRestore();
    expect(idx.store.size).toBe(before);
    expect(idx.status().refresh).toMatchObject({ ok: false, failures: 1 });
    const res = await request(http(idx)).get('/ready');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ ok: true, run_index: 'ready', run_index_problem: 'refresh_failing' });
    await idx.refresh();
    expect(idx.status().refresh.ok).toBe(true);
  });
});

// ── Reconcile ───────────────────────────────────────────────────────────────

describe('reconcile pass', () => {
  let idx: RunIndex;
  beforeAll(async () => {
    await freshDb();
    idx = await startIndex({ refreshMs: 3_600_000, reconcileIntervalMs: 3_600_000, followIntervalMs: 3_600_000 });
  });
  afterAll(stopIndexes);

  it('keeps a genuine pending run whose row is moved to executed during a pass and back again', async () => {
    const r = await genuineRun('pending_approval');
    await idx.freshen();
    // The login can't move a finished row back (migration 026); the database owner can, which stands in for any such move.
    const step = idx.reconcileStep();
    await asOwner(q => q(`UPDATE action_runs SET current_state = 'executed' WHERE id = $1`, [r.id]).then(() => undefined));
    await step;
    for (let i = 0; i < 6; i++) await idx.reconcileStep();
    await idx.refresh();
    expect(idx.store.has(r.id)).toBe(true);
    expect(idx.store.hint(r.id)!.state).toBe('other');
    await asOwner(q => q(`UPDATE action_runs SET current_state = 'pending_approval' WHERE id = $1`, [r.id]).then(() => undefined));
    for (let i = 0; i < 6; i++) await idx.reconcileStep();
    await idx.refresh();
    expect(idx.store.hint(r.id)!.state).toBe('pending_approval');
    const { body } = await list(http(idx), 'state=pending_approval');
    expect(body.runs.map(x => x['id'])).toContain(r.id);
  });

  it('removes an entry when a verified finishing event exists (here, one no follow step has applied)', async () => {
    const r = await genuineRun('pending_approval');
    await idx.freshen();
    setLocalEventSink(null); // another instance rejects it
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await applyEventTx(c, r.id, { type: 'reject', approverId: APPROVER }, config);
      await c.query('COMMIT');
    } finally { c.release(); }
    setLocalEventSink(events => idx.noteLocal(events));
    expect(idx.store.has(r.id)).toBe(true);
    for (let i = 0; i < 6 && idx.store.has(r.id); i++) await idx.reconcileStep();
    expect(idx.store.has(r.id)).toBe(false);
  });

  it('adds a genuine working run it lacks (never removes one because of its row state)', async () => {
    const r = await genuineRun('pending_approval');
    idx.store.remove(r.id); // as if missed
    for (let i = 0; i < 12 && !idx.store.has(r.id); i++) await idx.reconcileStep();
    expect(idx.store.has(r.id)).toBe(true);
  });
});

// ── Rewind ──────────────────────────────────────────────────────────────────

describe('rewind', () => {
  it('a database restored to an earlier point is detected and rebuilt, keeping the entries meanwhile', async () => {
    await freshDb();
    const idx = await startIndex({ refreshMs: 3_600_000 });
    const r = await genuineRun('pending_approval');
    await idx.freshen();
    const { rows: h } = await admin.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
    const restorePoint = Number(h[0]!.seq_no);
    // R is rejected: the index drops it.
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await applyEventTx(c, r.id, { type: 'reject', approverId: APPROVER }, config);
      await c.query('COMMIT');
    } finally { c.release(); }
    await idx.freshen();
    await idx.catchUp(5000);
    expect(idx.store.has(r.id)).toBe(false);
    // Restore to before the rejection (what a restore from backup does), then new work arrives.
    await asOwner(async q => {
      await q('DELETE FROM approval_receipts WHERE correlation_id = $1', [r.correlationId]);
      await q('DELETE FROM audit_events WHERE seq_no > $1', [restorePoint]);
      await q(`UPDATE action_runs SET current_state = 'pending_approval', terminal_at = NULL, retention_delete_at = NULL WHERE id = $1`, [r.id]);
      await q(`UPDATE audit_chain_head SET seq_no = $1, event_hash = (SELECT event_hash FROM audit_events WHERE seq_no = $1) WHERE id = 1`, [restorePoint]);
    });
    setLocalEventSink(null);
    const q1 = await genuineRun('pending_approval');
    const q2 = await genuineRun('pending_approval');
    setLocalEventSink(events => idx.noteLocal(events));
    await idx.catchUp(5000);
    await until(() => idx.indexState === 'ready' && idx.store.has(r.id), 60_000);
    expect(idx.store.has(q1.id) && idx.store.has(q2.id)).toBe(true);
    const { body } = await list(http(idx), 'state=pending_approval');
    expect(body.runs.map(x => x['id'])).toEqual(expect.arrayContaining([r.id, q1.id, q2.id]));
    await stopIndexes();
  });
});

// ── Restart ─────────────────────────────────────────────────────────────────

describe('restart', () => {
  it('a new instance builds the same entries from the database, without runs that finished while none ran', async () => {
    await freshDb();
    const first = await startIndex({ refreshMs: 3_600_000 });
    const runs = {
      proposed: await genuineRun('proposed'), pending_approval: await genuineRun('pending_approval'),
      approved: await genuineRun('approved'), executing: await genuineRun('executing', { viaApproval: true }),
      outcome_unknown: await genuineRun('outcome_unknown', { viaApproval: true }),
    };
    const finishing = await genuineRun('pending_approval');
    await first.freshen();
    for (const r of [...Object.values(runs), finishing]) expect(first.store.has(r.id)).toBe(true);
    await stopIndexes();
    // While no instance runs: one is rejected.
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      expect((await applyEventTx(c, finishing.id, { type: 'reject', approverId: APPROVER }, config)).ok).toBe(true);
      await c.query('COMMIT');
    } finally { c.release(); }
    const second = await startIndex({ refreshMs: 3_600_000 });
    expect(second.store.has(finishing.id)).toBe(false);
    for (const [state, r] of Object.entries(runs)) {
      expect([state, second.store.hint(r.id)?.state]).toEqual([state, state]);
    }
    expect(second.store.size).toBe(Object.keys(runs).length);
    await stopIndexes();
  });
});

// ── Build timing ────────────────────────────────────────────────────────────

describe('stop', () => {
  it.each([
    ['refresh', 'FROM action_runs WHERE id = ANY'],
    ['reconcile', 'correlation_id FROM action_runs'],
  ])('waits for a %s pass in progress: afterwards the index sends no query', async (_pass, text) => {
    await freshDb();
    await seedRun(admin, config, { state: 'pending_approval', actorId: AGENT });
    let inPass = 0;
    let sent = 0;
    let slowed = false;
    // On every connection: the reconcile's scan runs on a client of its own, the rest through pool.query.
    class SlowClient extends Client {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      override query(...args: any[]): any {
        sent++;
        const real = super.query.bind(this) as unknown as (...a: unknown[]) => unknown;
        if (!slowed || typeof args[0] !== 'string' || !args[0].includes(text)) return real(...args);
        inPass++;
        const cb = args.find(x => typeof x === 'function') as ((err: Error | null, res?: unknown) => void) | undefined;
        const p = new Promise(r => setTimeout(r, 300)).then(() => real(...args.filter(x => typeof x !== 'function'))).finally(() => { inPass--; });
        if (!cb) return p;
        p.then(res => cb(null, res), (err: Error) => cb(err));
        return undefined;
      }
    }
    const slow = new Pool({ ...app.options, Client: SlowClient } as PoolConfig);
    const idx = new RunIndex(slow, { keys: config.auditHmacKeys, warnEntries: 100_000, refreshMs: 30, reconcileIntervalMs: 30, followIntervalMs: 30 });
    idx.start();
    await until(() => idx.indexState === 'ready');
    slowed = true;
    await until(() => inPass > 0);
    await idx.stop();
    expect(inPass).toBe(0);
    const before = sent;
    await new Promise(r => setTimeout(r, 500));
    expect(sent).toBe(before);
    await slow.end();
  });
});

describe('build timing', () => {
  it('the build logs where its time went (row scan, proposal checks, events located, loaded, verified)', async () => {
    await freshDb();
    const g = [await genuineRun('pending_approval'), await genuineRun('approved')];
    const junk = await junkRuns(app, 300, { state: 'pending_approval' });
    await junkEvents(app, junk.map(j => junkProposal(j)));
    const spy = jest.spyOn(logger, 'info');
    try {
      // Its own verdict cache, as a newly started gateway has (nothing known yet).
      const idx = await startIndex({ verdicts: new ProposalVerdicts() });
      expect(idx.store.size).toBe(g.length);
      const line = spy.mock.calls.map(c => c[0] as unknown as Record<string, unknown>)
        .find(o => typeof o === 'object' && o !== null && o['step'] === 'run_index_built');
      expect(line).toBeDefined();
      expect(line).toMatchObject({ mode: 'building', rows_read: 302, genuine_added: 2, events_located: 302, events_loaded: 302, runs_checked: 302 });
      for (const k of ['duration_ms', 'row_scan_ms', 'proposal_check_ms', 'event_locate_ms', 'event_load_ms', 'event_verify_ms']) {
        expect([k, typeof line![k]]).toEqual([k, 'number']);
        expect(line![k] as number).toBeGreaterThanOrEqual(0);
      }
      // Each part is within the whole.
      expect((line!['event_locate_ms'] as number) + (line!['event_load_ms'] as number) + (line!['event_verify_ms'] as number))
        .toBeLessThanOrEqual((line!['proposal_check_ms'] as number) + 1);
      expect(idx.lastBuild).toMatchObject({ rows_read: 302, runs_checked: 302 });
    } finally { spy.mockRestore(); }
    await stopIndexes();
  });
});

// ── Before the first build ──────────────────────────────────────────────────

describe('until the first build is done', () => {
  it('every path uses the ids found so far plus the walk; the queue and /ready say so', async () => {
    await freshDb();
    await junkRuns(app, 5000, { state: 'pending_approval' });
    const pending = await genuineRun('pending_approval');
    const approved = await genuineRun('approved');
    const idx = await startIndex({ buildStepDelayMs: 2000, scanBatch: 500 }, false);
    expect(idx.indexState).toBe('building');

    const ready = await request(http(idx)).get('/ready');
    expect(ready.status).toBe(200);
    expect(ready.body).toMatchObject({ ok: true, run_index: 'building' });

    const { body } = await list(http(idx), 'state=pending_approval');
    expect(body.runs.map(x => x['id'])).toContain(pending.id);
    expect(body['incomplete']).toBe(true);
    expect(body['run_index']).toMatchObject({ state: 'building' });
    // The walk checked every row, so the count is right although the index isn't built.
    expect(body).toMatchObject({ unverified_hidden: 5000, unverified_unchecked: 0, unverified_hidden_exact: true });

    const e = await eligibleRuns(app, execConfig(idx), 5);
    expect(e.approved).toContain(approved.id);
    await execute([approved.id], execConfig(idx));
    expect(await stateOf(approved.id)).toBe('executed');
    await stopIndexes();
  });
});

// ── The queue's order and pagination ───────────────────────────────────────

describe('queue pagination', () => {
  let idx: RunIndex;
  let ids: string[];
  beforeAll(async () => {
    await freshDb();
    idx = await startIndex({ refreshMs: 3_600_000 });
    const runs: SeededRun[] = [];
    for (let i = 0; i < 9; i++) runs.push(await genuineRun('pending_approval'));
    ids = runs.map(r => r.id);
    // Times that differ only in microseconds, and equal times (then by id).
    const base = '2026-06-01 12:00:00.000000+00';
    const offs = [3, 1, 1, 2, 0, 5, 1, 4, 2];
    await asOwner(async q => {
      for (let i = 0; i < runs.length; i++) {
        await q(`UPDATE action_runs SET created_at = $2::timestamptz + $3 * interval '1 microsecond',
                                        updated_at = $2::timestamptz + $4 * interval '1 microsecond' WHERE id = $1`,
          [runs[i]!.id, base, offs[i], offs[(i + 4) % offs.length]]);
      }
    });
    await idx.refresh();
  });
  afterAll(stopIndexes);

  for (const sort of ['created_at_asc', 'updated_at_desc']) {
    it(`${sort}: every page size walks every run once, in SQL order`, async () => {
      const col = sort === 'created_at_asc' ? 'created_at ASC, id ASC' : 'updated_at DESC, id DESC';
      const { rows } = await admin.query<{ id: string }>(`SELECT id FROM action_runs WHERE id = ANY($1::uuid[]) ORDER BY ${col}`, [ids]);
      const want = rows.map(r => r.id);
      for (const limit of [1, 2, 4, 9]) {
        const seen: string[] = [];
        let cursor: string | null = null;
        for (let page = 0; page < 20; page++) {
          const { body } = await list(http(idx), `state=pending_approval&sort=${sort}&limit=${limit}${cursor ? `&cursor=${cursor}` : ''}`);
          seen.push(...body.runs.map(r => r['id'] as string));
          cursor = body['next_cursor'] as string | null;
          if (cursor === null) break;
        }
        expect([limit, seen]).toEqual([limit, want]);
      }
    });
  }

  it('rows changing faster than the retries: incomplete, next_cursor not null; the hidden count is right all the same', async () => {
    // Hints say pending for three runs whose rows the login moved on (no refresh yet).
    for (const id of ids.slice(0, 3)) await app.query(`UPDATE action_runs SET current_state = 'rejected' WHERE id = $1`, [id]);
    const { body } = await list(http(idx, { queueRetries: 0 }), 'state=pending_approval&limit=25');
    expect(body['incomplete']).toBe(true);
    expect(body['next_cursor']).not.toBeNull();
    // Six rows in the state, all genuine: nothing hidden, whatever the page missed.
    expect(body).toMatchObject({ unverified_hidden: 0, unverified_unchecked: 0, unverified_hidden_exact: true });
    // With retries, the hints are corrected and the list is complete again.
    const again = await list(http(idx), 'state=pending_approval&limit=25');
    expect(again.body['incomplete']).toBe(false);
    expect(again.body.runs).toHaveLength(6);
  });
});

// ── The queue's hidden count ────────────────────────────────────────────────

describe(`hidden count: capped at entries hinted + ${HIDDEN_COUNT_CAP_OVER_HINTED}`, () => {
  let idx: RunIndex;
  let genuine: SeededRun[];
  beforeAll(async () => {
    await freshDb();
    genuine = [await genuineRun('pending_approval'), await genuineRun('pending_approval')];
    idx = await startIndex({ refreshMs: 1000 });
    await until(() => idx.status().fresh, 30_000);
  });
  afterAll(stopIndexes);

  const page1 = async () => {
    await until(() => idx.status().fresh, 30_000);
    return (await list(http(idx), 'state=pending_approval&limit=25')).body;
  };

  it('below the cap: exact', async () => {
    await junkRuns(app, HIDDEN_COUNT_CAP_OVER_HINTED - 1, { state: 'pending_approval', idPrefix: '00000001' });
    const body = await page1();
    expect(body['unverified_hidden']).toBe(HIDDEN_COUNT_CAP_OVER_HINTED - 1);
    expect(body['unverified_hidden_exact']).toBe(true);
    expect(body['incomplete']).toBe(false);
  });

  it('at the cap: the lower bound, inexact', async () => {
    await junkRuns(app, 1, { state: 'pending_approval', idPrefix: '00000002' });
    const body = await page1();
    expect(body['unverified_hidden']).toBe(HIDDEN_COUNT_CAP_OVER_HINTED);
    expect(body['unverified_hidden_exact']).toBe(false);
  });

  it('above the cap: the same lower bound, inexact; the genuine runs still on page 1', async () => {
    await junkRuns(app, 5000, { state: 'pending_approval', idPrefix: '00000003' });
    const body = await page1();
    expect(body['unverified_hidden']).toBe(HIDDEN_COUNT_CAP_OVER_HINTED);
    expect(body['unverified_hidden_exact']).toBe(false);
    expect(body.runs.map(r => r['id'])).toEqual(expect.arrayContaining(genuine.map(r => r.id)));
    expect(body['incomplete']).toBe(false);
  });

  it('one count per state shared by concurrent requests, kept 10 s; a cold request counts again', async () => {
    const counts = () => spy.mock.calls.filter(c => typeof c[0] === 'string' && (c[0] as string).includes('SELECT id FROM action_runs WHERE current_state = $1 ORDER BY created_at, id LIMIT $2')).length;
    const spy = jest.spyOn(Client.prototype, 'query'); // the count runs on a checked-out client
    try {
      resetHiddenCounts_TEST_ONLY();
      const a = http(idx);
      const get = () => request(a).get('/runs?state=pending_approval').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
      const res = await Promise.all([get(), get(), get()]);
      expect(res.map(r => r.status)).toEqual([200, 200, 200]);
      expect(counts()).toBe(1);
      await get();
      expect(counts()).toBe(1); // cached
      resetHiddenCounts_TEST_ONLY();
      await get();
      expect(counts()).toBe(2); // cold again
    } finally { spy.mockRestore(); }
  });

  it('stale hints never make a genuine row hidden (or the count negative)', async () => {
    // More genuine runs than one page reads, so the page doesn't correct every hint.
    await asOwner(q => q(`DELETE FROM action_runs WHERE idempotency_key LIKE 'junk-%'`).then(() => undefined));
    const more: SeededRun[] = [];
    for (let i = 0; i < 10; i++) more.push(await genuineRun('pending_approval'));
    await idx.freshen();
    await idx.refresh();
    // The login moves the newest three on; then refreshing fails (hints go stale).
    for (const r of more.slice(-3)) await app.query(`UPDATE action_runs SET current_state = 'rejected' WHERE id = $1`, [r.id]);
    const spy = jest.spyOn(app, 'query').mockImplementation((() => Promise.reject(new Error('connection lost'))) as never);
    await idx.refresh();
    spy.mockRestore();
    expect(idx.status().fresh).toBe(false);
    const { body } = await list(http(idx), 'state=pending_approval&limit=1');
    expect(idx.store.countInState('pending_approval')).toBeGreaterThan(more.length - 3 + genuine.length - 0); // still hinted pending
    // Nine rows in the state, all genuine and all entries: exactly none hidden.
    expect(body).toMatchObject({ unverified_hidden: 0, unverified_unchecked: 0, unverified_hidden_exact: true });
    await idx.refresh();
  });
});

// ── Over the limit ──────────────────────────────────────────────────────────

describe('over RUN_INDEX_WARN_ENTRIES', () => {
  it('warns and drops nothing', async () => {
    await freshDb();
    for (let i = 0; i < 5; i++) await genuineRun('pending_approval');
    const idx = await startIndex({ warnEntries: 2 });
    expect(idx.store.size).toBe(5);
    expect(idx.status().overLimit).toBe(true);
    const ready = await request(http(idx)).get('/ready');
    expect(ready.status).toBe(200);
    expect(ready.body).toMatchObject({ ok: true, run_index: 'ready', run_index_problem: 'over_limit' });
    await stopIndexes();
  });
});

