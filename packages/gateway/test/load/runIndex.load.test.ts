/**
 * Run index load test (npm run test:load). Separate from the integration tests:
 * it needs a disk-backed throwaway database in LOAD_DATABASE_URL (test/load/loadDb.ts)
 * and takes a long time. Targets (docs/operations.md, "Run index load test"):
 *
 *   startup, 1M junk rows (and 1M junk proposed events)   <= 90 s
 *   startup, no junk                                       <= 10 s
 *   memory                                                 <= 25 MB per 100k entries
 *   follow 1M junk proposed events                         <= 75 s
 *   idle executor poll (10k indexed runs)                  <= 5 ms   (p95)
 *   queue page 1, cold hidden count (10k indexed runs)     <= 100 ms (p95)
 *   approval to execution under the flood               reported
 *   recover-runs dry run / apply (1M junk rows)            <= 5 min / <= 10 min
 *   at 100k indexed runs: executor and queue reported (with the in-memory sort)
 *
 * The flood is measured with stale statistics: action_runs is analyzed while pending
 * runs are rare (LOAD_BACKGROUND finished rows, default 50000, and 100 pending ones),
 * then filled with autovacuum off. LOAD_ANALYZE=1 analyzes before a phase measures.
 *
 * LOAD_GENUINE (default 10000) and LOAD_JUNK (default 1000000) change the sizes
 * (LOAD_SKIP_100K=1 leaves out the 100k step);
 * LOAD_REPORT=<file> also writes the measurements as JSON.
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from '../helpers/migrate';
import { seedRunTx } from '../helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns, type JunkRun } from '../helpers/junk';
import { assertDisposableLoadDb, loadDatabaseUrl } from './loadDb';
import { loadConfig, type GatewayConfig } from '@gateway/config';
import { createApp } from '@gateway/app';
import { loadCatalog } from '@gateway/tools/catalog';
import type { ToolCatalog } from '@gateway/tools/registry';
import { createExecutor } from '@gateway/executor';
import type { GitHubConnector } from '@gateway/connectors/types';
import { eligibleRuns, type ExecutorConfig } from '@gateway/executor/worker';
import { RunIndex } from '@gateway/runIndex';
import { IndexStore } from '@gateway/runIndex/store';
import { setLocalEventSink } from '@gateway/runIndex/localEvents';
import { resetHiddenCounts_TEST_ONLY, type QueueTiming } from '@gateway/routes/runs';
import { readFileSync } from 'node:fs';
import { recoverRuns } from '@gateway/cli/recover-runs';
import { ProposalVerdicts } from '@gateway/audit/proposals';
import { registerAuditKeys } from '@gateway/cli/register-audit-keys';

jest.setTimeout(4 * 3_600_000);

const DB_URL = loadDatabaseUrl();
const N_GENUINE = Number(process.env['LOAD_GENUINE'] ?? 10_000);
const N_JUNK = Number(process.env['LOAD_JUNK'] ?? 1_000_000);
const AT_100K = 100_000;
/**
 * LOAD_PHASE: 'all' (default) runs everything below. 'seed' resets the database, seeds the
 * genuine runs and the flood, and stops. 'startup' measures startup with the flood already
 * there (no reset), e.g. once after restarting the database container (cold) and once more
 * (warm); LOAD_STARTUP_LABEL names the measurement. 'queue' measures the idle executor, the
 * queue (also with its hidden-count cache left on) and approval-to-execution on it; LOAD_VACUUM=1 vacuums first. LOAD_LIVE_FLOOD=1 adds
 * approvals while junk approved runs are being written (it leaves those rows behind).
 * 'recover' runs recover-runs, dry run and --apply: last, it removes the flood.
 */
const PHASE = process.env['LOAD_PHASE'] ?? 'all';
if (!['all', 'seed', 'startup', 'queue', 'recover'].includes(PHASE)) throw new Error('LOAD_PHASE: all, seed, startup, queue or recover');
const ON_FLOOD = ['startup', 'queue', 'recover'].includes(PHASE);
const N_BACKGROUND = Number(process.env['LOAD_BACKGROUND'] ?? 50_000);
const STARTUP_LABEL = process.env['LOAD_STARTUP_LABEL'] ?? 'startup';
/** LOAD_SKIP_100K=1: leave out the 100k step (a quick run of the suite itself). */
const SKIP_100K = process.env['LOAD_SKIP_100K'] === '1';
const APP_PW = 'load-app-pw-not-a-secret';
const AGENT = 'load-agent';
const APPROVER = 'load-approver';
const APPROVER_TOKEN = 'load-approver-token-that-is-32-ch!!';

const report: Record<string, unknown> = { genuine: N_GENUINE, junk: N_JUNK };
const note = (key: string, value: unknown) => {
  report[key] = value;
  process.stdout.write(`[load] ${key}: ${JSON.stringify(value)}\n`);
};

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;
const indexes: RunIndex[] = [];

function loadTestConfig(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: AGENT, AGENT_TOKEN: 'load-agent-token-that-is-32-chars!!',
    APPROVER_ID: APPROVER, APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:load-audit-key-that-is-32-chars-ok!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'9'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'load-redaction-key-that-32-chars!!', EXECUTOR_ENABLED: 'false',
    // The per-actor throttle would answer 429 to a test polling this fast; it is not what is measured.
    RATE_BUCKET_CAPACITY: '1000000', RATE_REFILL_PER_SEC: '1000000',
  });
  delete process.env['IDENTITY_TABLE_MODE'];
  try { return { ...loadConfig(), catalogVersion: 'cat-v1' }; } finally { process.env = saved; }
}

const execConfig = (runIndex: RunIndex): ExecutorConfig => ({
  payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
  retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
  resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
  approverId: config.approverId, executionWindowSecs: config.executionWindowSecs, runIndex,
});

function newIndex(opts: Partial<ConstructorParameters<typeof RunIndex>[1]> = {}): RunIndex {
  const idx = new RunIndex(app, { keys: config.auditHmacKeys, warnEntries: 10_000_000, refreshMs: 5000, ...opts });
  indexes.push(idx);
  return idx;
}

async function until(cond: () => boolean | Promise<boolean>, ms: number): Promise<void> {
  const end = Date.now() + ms;
  while (!(await cond())) {
    if (Date.now() > end) throw new Error('timed out');
    await new Promise(r => setTimeout(r, 20));
  }
}

async function stopIndexes(): Promise<void> {
  for (const i of indexes.splice(0)) await i.stop();
  setLocalEventSink(null);
}

/** Genuine pending runs, `n` of them, 500 per transaction (one audit append each, as the gateway writes them). */
async function seedGenuine(n: number): Promise<void> {
  setLocalEventSink(null);
  const t0 = performance.now();
  for (let done = 0; done < n;) {
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      const k = Math.min(500, n - done);
      for (let i = 0; i < k; i++) {
        await seedRunTx(c, config, {
          state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT,
          approvedBy: APPROVER, payload: { q: randomUUID() },
        });
      }
      await c.query('COMMIT');
      done += k;
    } catch (err) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally { c.release(); }
  }
  process.stdout.write(`[load] seeded ${n} genuine runs in ${Math.round(performance.now() - t0)} ms\n`);
}

function stats(xs: number[]): { p50: number; p95: number; max: number; n: number } {
  const s = [...xs].sort((a, b) => a - b);
  const at = (q: number) => Math.round(s[Math.min(s.length - 1, Math.floor(q * s.length))]! * 100) / 100;
  return { p50: at(0.5), p95: at(0.95), max: Math.round(s[s.length - 1]! * 100) / 100, n: s.length };
}

async function time<T>(fn: () => Promise<T>): Promise<[number, T]> {
  const t0 = performance.now();
  const v = await fn();
  return [performance.now() - t0, v];
}

/** Idle executor polls (nothing approved): eligibleRuns as the executor calls it. */
async function executorIdle(idx: RunIndex, n = 300): Promise<ReturnType<typeof stats>> {
  const cfg = execConfig(idx);
  for (let i = 0; i < 20; i++) await eligibleRuns(app, cfg, 6);
  const xs: number[] = [];
  for (let i = 0; i < n; i++) {
    const [ms, e] = await time(() => eligibleRuns(app, cfg, 6));
    expect(e.approved.length + e.executing.length).toBe(0);
    xs.push(ms);
  }
  return stats(xs);
}

type Stats = ReturnType<typeof stats>;
interface QueueResult { total: Stats; steps: Record<keyof QueueTiming, Stats> }

/**
 * GET /runs?state=pending_approval page 1, each with a cold hidden count (the 10 s cache is
 * cleared before every request), with the gateway's own time per step (QueueTiming).
 * keepCache: with the cache left on, as in the gateway (filled before the first request measured).
 */
async function queuePolls(idx: RunIndex, n = 100, keepCache = false): Promise<QueueResult> {
  const timings: QueueTiming[] = [];
  const http = createApp(config, app, catalog, undefined, undefined, undefined, { runIndex: idx, onQueueTiming: t => timings.push(t) });
  const get = () => request(http).get('/runs?state=pending_approval&limit=25').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
  for (let i = 0; i < 5; i++) { resetHiddenCounts_TEST_ONLY(); await get(); }
  timings.length = 0;
  const xs: number[] = [];
  for (let i = 0; i < n; i++) {
    if (!keepCache) resetHiddenCounts_TEST_ONLY();
    const [ms, res] = await time(async () => get());
    expect(res.status).toBe(200);
    expect(res.body.runs).toHaveLength(25);
    expect(res.body.runs.every((r: { verified: boolean }) => r.verified)).toBe(true);
    expect(res.body.incomplete).toBe(false);
    xs.push(ms);
  }
  http.stop();
  expect(timings).toHaveLength(n);
  const keys = Object.keys(timings[0]!) as Array<keyof QueueTiming>;
  const steps = Object.fromEntries(keys.map(k => [k, stats(timings.map(t => t[k]))])) as Record<keyof QueueTiming, Stats>;
  return { total: stats(xs), steps };
}

/**
 * Approval to execution: a genuine pending run is approved over HTTP while an executor
 * polls as it does in the gateway; the time from the approve request to the connector's
 * call.
 */
async function approvals(idx: RunIndex, n = 30): Promise<Stats> {
  const called = new Map<string, number>();
  const connector: GitHubConnector = { call: async (_tool, payload) => { called.set((payload as { q: string }).q, performance.now()); return { ok: true, data: {} }; } };
  const executor = createExecutor(app, { ...execConfig(idx), executorPollMs: config.executorPollMs, executorBatchSize: config.executorBatchSize }, catalog, connector);
  const http = createApp(config, app, catalog, undefined, undefined, undefined, { runIndex: idx });
  setLocalEventSink(events => idx.noteLocal(events)); // seeding clears it
  executor.start();
  const xs: number[] = [];
  try {
    for (let i = 0; i < n; i++) {
      const q = randomUUID();
      const c = await admin.connect();
      let run;
      try {
        await c.query('BEGIN');
        run = await seedRunTx(c, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, payload: { q }, catalogVersion: config.catalogVersion ?? null });
        await c.query('COMMIT');
      } finally { c.release(); }
      const t0 = performance.now();
      const res = await request(http).post(`/approval/${run.correlationId}/approve`).set('Authorization', `Bearer ${APPROVER_TOKEN}`).send({ binding_hash: run.hash });
      expect({ status: res.status, error: (res.body as { error?: string }).error }).toEqual({ status: 200, error: undefined });
      await until(() => called.has(q), 300_000);
      xs.push(called.get(q)! - t0);
      await until(async () => (await admin.query<{ s: string }>('SELECT current_state AS s FROM action_runs WHERE id = $1', [run.id])).rows[0]!.s === 'executed', 60_000);
    }
  } finally { await executor.stop(); http.stop(); }
  return stats(xs);
}

/** When the flood of junk rows began (database time). */
let floodStart: string | null = null;

/** Whether any vacuum (auto or manual) has run on action_runs since the flood began, and whether autovacuum is on for it. */
async function vacuumState(): Promise<{ vacuumedSinceFlood: boolean; autovacuum_enabled: boolean }> {
  const { rows } = await admin.query<{ vacuumed: boolean; reloptions: string[] | null }>(
    `SELECT (greatest(s.last_autovacuum, s.last_vacuum) >= $1::timestamptz) IS TRUE AS vacuumed, c.reloptions
       FROM pg_stat_user_tables s JOIN pg_class c ON c.oid = s.relid WHERE s.relname = 'action_runs'`, [floodStart]);
  return { vacuumedSinceFlood: rows[0]!.vacuumed, autovacuum_enabled: !(rows[0]!.reloptions ?? []).includes('autovacuum_enabled=false') };
}

/** The in-memory part of a queue page: choosing the first page's keys among every entry. */
function topKStats(idx: RunIndex, n = 200): ReturnType<typeof stats> {
  const xs: number[] = [];
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    idx.store.topK('pending_approval', 'created_at_asc', null, 31);
    xs.push(performance.now() - t0);
  }
  return stats(xs);
}

beforeAll(async () => {
  await assertDisposableLoadDb(DB_URL);
  admin = new Pool({ connectionString: DB_URL, max: 6 });
  config = loadTestConfig();
  catalog = loadCatalog(join(__dirname, '..', 'fixtures', 'tools.json')).catalog;
  if (!ON_FLOOD) await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 10 });
  if (ON_FLOOD) {
    if (process.env['LOAD_ANALYZE'] === '1') await admin.query('ANALYZE action_runs');
    return;
  }
  // The statistics are taken now, while pending runs are rare, and stay as they are (autovacuum off).
  await admin.query('ALTER TABLE action_runs SET (autovacuum_enabled = false)');
  if (N_BACKGROUND > 0) await junkRuns(app, N_BACKGROUND, { state: 'blocked', retention: 'none' });
  const rare = Math.min(100, N_GENUINE);
  await seedGenuine(rare);
  await admin.query('ANALYZE action_runs');
  await seedGenuine(N_GENUINE - rare);
  await registerAuditKeys(admin, config.auditHmacKeys); // as migrate does: recover-runs needs it
});

/** Junk rows (pending, ids the login picked to sort first) and a junk proposed event for each, autovacuum off on action_runs. */
async function flood(): Promise<JunkRun[]> {
  floodStart = (await admin.query<{ t: string }>('SELECT clock_timestamp()::text AS t')).rows[0]!.t;
  let junk: JunkRun[] = [];
  const t0 = performance.now();
  for (let done = 0; done < N_JUNK; done += 100_000) {
    const part = await junkRuns(app, Math.min(100_000, N_JUNK - done), { state: 'pending_approval', idPrefix: (1 + done / 100_000).toString(16).padStart(8, '0') });
    await junkEvents(app, part.map(j => junkProposal(j)));
    junk = junk.concat(part);
  }
  process.stdout.write(`[load] wrote ${N_JUNK} junk rows and events in ${Math.round(performance.now() - t0)} ms\n`);
  const { rows: sz } = await admin.query<{ events: string; runs: string }>(
    `SELECT pg_size_pretty(pg_total_relation_size('audit_events')) AS events, pg_size_pretty(pg_total_relation_size('action_runs')) AS runs`);
  note('table_sizes', sz[0]);
  return junk;
}

/** Block reads in this database (pg_stat_database): from shared buffers, from the OS, and read time (track_io_timing). */
async function ioStats(): Promise<{ hit: number; read: number; readMs: number }> {
  const { rows } = await admin.query<{ hit: string; read: string; ms: number }>(
    `SELECT blks_hit AS hit, blks_read AS read, blk_read_time AS ms FROM pg_stat_database WHERE datname = current_database()`);
  return { hit: Number(rows[0]!.hit), read: Number(rows[0]!.read), readMs: Number(rows[0]!.ms) };
}

/**
 * A new index (its own, empty verdict cache, as a restarted gateway has) on the flooded
 * database, timed to ready, with its build breakdown and the database's block reads.
 */
async function measureStartup(label: string): Promise<{ ms: number; idx: RunIndex }> {
  const before = await ioStats();
  const idx = newIndex({ verdicts: new ProposalVerdicts() });
  const t0 = performance.now();
  idx.start();
  await until(() => idx.indexState === 'ready', 1_800_000);
  const ms = performance.now() - t0;
  // Sessions report their block counts about a second after they go idle.
  await new Promise(r => setTimeout(r, 2500));
  const after = await ioStats();
  note(`${label}_ms`, Math.round(ms));
  note(`${label}_build`, idx.lastBuild);
  const mb = (blocks: number) => Math.round(blocks * 8 / 1024);
  note(`${label}_db_io`, {
    shared_buffer_hits_mb: mb(after.hit - before.hit), read_from_os_mb: mb(after.read - before.read),
    read_time_ms: Math.round(after.readMs - before.readMs),
  });
  expect(idx.store.size).toBe(N_GENUINE);
  return { ms, idx };
}

afterAll(async () => {
  await stopIndexes();
  await app?.end().catch(() => undefined);
  await admin?.end();
  if (process.env['LOAD_REPORT']) writeFileSync(process.env['LOAD_REPORT'], JSON.stringify(report, null, 2));
  process.stdout.write(`[load] report ${JSON.stringify(report)}\n`);
});

(PHASE === 'all' ? describe : describe.skip)('run index under load', () => {
  let main: RunIndex;

  it(`startup without junk (${N_GENUINE} genuine pending runs): <= 10 s`, async () => {
    const idx = newIndex();
    const t0 = performance.now();
    idx.start();
    await until(() => idx.indexState === 'ready', 120_000);
    const ms = performance.now() - t0;
    note('startup_no_junk_ms', Math.round(ms));
    expect(idx.store.size).toBe(N_GENUINE);
    await stopIndexes();
    expect(ms).toBeLessThanOrEqual(10_000);
  });

  it(`follow ${N_JUNK} junk proposed events: <= 75 s`, async () => {
    const idx = newIndex({ followIntervalMs: 3_600_000 }); // followed by hand below
    idx.start();
    await until(() => idx.indexState === 'ready', 120_000);
    await flood();
    const [ms] = await time(async () => { while (!(await idx.catchUp(10_000))) { /* next round */ } });
    note('follow_junk_events_ms', Math.round(ms));
    expect(idx.status().behindEvents).toBe(0);
    expect(idx.store.size).toBe(N_GENUINE);
    await stopIndexes();
    expect(ms).toBeLessThanOrEqual(75_000);
  });

  it(`migration 032 at ${N_JUNK} junk events: rewrite time (reported)`, async () => {
    // Undo 032, then apply the migration file as npm run migrate does (no gateway connected).
    await stopIndexes();
    await admin.query(`ALTER TABLE audit_events DROP CONSTRAINT chk_audit_events_byte_size;
      ALTER TABLE audit_events DROP COLUMN byte_size;
      ALTER TABLE action_runs DROP CONSTRAINT chk_action_runs_catalog_version_size, DROP CONSTRAINT chk_action_runs_key_id_size,
        DROP CONSTRAINT chk_action_runs_payload_size, DROP CONSTRAINT chk_action_runs_execution_result_size;
      ALTER TABLE quorum_votes DROP CONSTRAINT chk_quorum_votes_size;
      DROP FUNCTION repair_oversized_run_columns(uuid, text);`);
    const { rows: before } = await admin.query<{ events: string; bytes: string; n: string }>(
      `SELECT pg_size_pretty(pg_total_relation_size('audit_events')) AS events, pg_total_relation_size('audit_events') AS bytes,
              (SELECT count(*) FROM audit_events) AS n`);
    const sql = readFileSync(join(__dirname, '..', '..', '..', '..', 'migrations', '032_size_limits.sql'), 'utf8');
    const c = await admin.connect();
    try {
      c.on('notice', () => undefined);
      const [ms] = await time(() => c.query(sql));
      note('migration_032', { ms: Math.round(ms), audit_events: Number(before[0]!.n), size_before: before[0]!.events });
    } finally { c.release(); }
    const { rows: after } = await admin.query<{ events: string }>(`SELECT pg_size_pretty(pg_total_relation_size('audit_events')) AS events`);
    note('migration_032_size_after', after[0]!.events);
  });

  it(`startup with ${N_JUNK} junk rows and events: <= 90 s`, async () => {
    const r = await measureStartup('startup_with_junk');
    main = r.idx;
    expect(r.ms).toBeLessThanOrEqual(90_000);
  });

  it(`idle executor poll at ${N_GENUINE} indexed runs: p95 <= 5 ms`, async () => {
    const s = await executorIdle(main);
    note(`executor_idle_${N_GENUINE}`, s);
    expect(s.p95).toBeLessThanOrEqual(5);
  });

  it(`queue page 1, cold hidden count, ${N_GENUINE} indexed runs, flooded rows not yet vacuumed: p95 <= 100 ms`, async () => {
    expect(await vacuumState()).toEqual({ vacuumedSinceFlood: false, autovacuum_enabled: false });
    const r = await queuePolls(main);
    note(`queue_${N_GENUINE}_unvacuumed`, r);
    expect(await vacuumState()).toMatchObject({ vacuumedSinceFlood: false });
    expect(r.total.p95).toBeLessThanOrEqual(100);
  });

  it(`queue page 1, cold hidden count, ${N_GENUINE} indexed runs, after VACUUM: p95 <= 100 ms`, async () => {
    await admin.query('VACUUM (ANALYZE) action_runs');
    await admin.query('ALTER TABLE action_runs RESET (autovacuum_enabled)');
    expect(await vacuumState()).toEqual({ vacuumedSinceFlood: true, autovacuum_enabled: true });
    const r = await queuePolls(main);
    note(`queue_${N_GENUINE}_vacuumed`, r);
    note(`queue_topk_${N_GENUINE}`, topKStats(main));
    expect(r.total.p95).toBeLessThanOrEqual(100);
  });

  it('memory: <= 25 MB per 100k entries', async () => {
    const gc = (global as { gc?: () => void }).gc;
    if (!gc) throw new Error('run with node --expose-gc (npm run test:load does)');
    const mem = () => { gc(); gc(); const m = process.memoryUsage(); return m.heapUsed + m.arrayBuffers; };
    const before = mem();
    const store = new IndexStore({ warnEntries: Infinity });
    {
      // Ids and hints as the index gets them: from node-postgres (crypto.randomUUID strings are
      // far larger in V8, about 470 bytes each, and would measure that instead).
      const { rows } = await app.query<{ id: string; created_us: string }>(
        `SELECT gen_random_uuid()::text AS id, (extract(epoch FROM clock_timestamp()) * 1000000)::bigint + g AS created_us
           FROM generate_series(1, ${AT_100K}) g`);
      for (const r of rows) {
        const us = Number(r.created_us);
        store.addFromRead(r.id, { state: 'pending_approval', claimed: false, createdUs: us, updatedUs: us, ttlUs: us + 86_400_000_000 }, store.nextStamp());
      }
    }
    const mb = (mem() - before) / (1024 * 1024);
    note('memory_mb_per_100k', Math.round(mb * 10) / 10);
    expect(store.size).toBe(AT_100K);
    expect(mb).toBeLessThanOrEqual(25);
  });

  it(`at ${AT_100K} indexed runs: executor and queue (reported)`, async () => {
    if (N_GENUINE >= AT_100K || SKIP_100K) return;
    await seedGenuine(AT_100K - N_GENUINE);
    await until(async () => { await main.catchUp(10_000); return main.store.size >= AT_100K; }, 1_800_000);
    note(`executor_idle_${AT_100K}`, await executorIdle(main));
    note(`queue_${AT_100K}`, await queuePolls(main));
    note(`queue_topk_${AT_100K}`, topKStats(main));
  });

  it(`recover-runs with ${N_JUNK} junk rows: dry run <= 5 min, apply <= 10 min`, async () => {
    await stopIndexes();
    await app.end(); // --apply refuses while the gateway's login is connected
    const [dryMs, dry] = await time(() => recoverRuns(admin, config.auditHmacKeys, { apply: false }));
    note('recover_runs_dry_ms', Math.round(dryMs));
    expect(dry.junk).toBe(N_JUNK + N_BACKGROUND);
    const [applyMs] = await time(() => recoverRuns(admin, config.auditHmacKeys, {
      // The junk proposals name key k1 and don't verify: the dry run warns, the owner confirms.
      apply: true, expectJunk: dry.junkFingerprint, allowFailedVerification: true,
    }));
    note('recover_runs_apply_ms', Math.round(applyMs));
    const { rows } = await admin.query<{ n: string }>(`SELECT count(*) AS n FROM action_runs WHERE current_state = 'pending_approval'`);
    expect(Number(rows[0]!.n)).toBe(SKIP_100K ? N_GENUINE : Math.max(N_GENUINE, AT_100K));
    expect(dryMs).toBeLessThanOrEqual(5 * 60_000);
    expect(applyMs).toBeLessThanOrEqual(10 * 60_000);
  });
});

(PHASE === 'seed' ? describe : describe.skip)('seed phase: the flood', () => {
  it(`${N_GENUINE} genuine runs, ${N_JUNK} junk rows and junk proposed events`, async () => {
    await flood();
    const { rows } = await admin.query<{ runs: string; proposed: string }>(
      `SELECT (SELECT count(*) FROM action_runs WHERE current_state = 'pending_approval') AS runs,
              (SELECT count(*) FROM audit_events WHERE event_type = 'proposed') AS proposed`);
    expect(Number(rows[0]!.runs)).toBe(N_GENUINE + N_JUNK);
    expect(Number(rows[0]!.proposed)).toBe(N_GENUINE + N_JUNK);
  });
});

(PHASE === 'queue' ? describe : describe.skip)('queue phase: on the flood already there', () => {
  let idx: RunIndex;
  const label = STARTUP_LABEL;
  beforeAll(async () => {
    if (process.env['LOAD_VACUUM'] === '1') await admin.query('VACUUM action_runs');
    const { rows } = await admin.query<{ vacuumed: boolean; analyzed: string | null }>(
      `SELECT last_vacuum IS NOT NULL OR last_autovacuum IS NOT NULL AS vacuumed, last_analyze::text AS analyzed
         FROM pg_stat_user_tables WHERE relname = 'action_runs'`);
    note(`${label}_table`, rows[0]);
    idx = newIndex();
    idx.start();
    await until(() => idx.indexState === 'ready', 1_800_000);
    expect(idx.store.countInState('pending_approval')).toBe(N_GENUINE);
  });

  it('idle executor poll: p95 <= 5 ms', async () => {
    const s = await executorIdle(idx);
    note(`${label}_executor_idle`, s);
    expect(s.p95).toBeLessThanOrEqual(5);
  });

  it('queue page 1, cold hidden count: p95 <= 100 ms', async () => {
    const r = await queuePolls(idx);
    note(`${label}_queue`, r);
    expect(r.total.p95).toBeLessThanOrEqual(100);
  });

  it('queue page 1, the hidden count cached as in the gateway (reported)', async () => {
    note(`${label}_queue_cache_on`, await queuePolls(idx, 100, true));
  });

  it('approval to execution (reported)', async () => {
    note(`${label}_approval_to_execution`, await approvals(idx));
  });

  (process.env['LOAD_LIVE_FLOOD'] === '1' ? it : it.skip)('approval to execution while junk approved runs are being written (reported)', async () => {
    let done = false;
    let written = 0;
    const flooding = (async () => {
      while (!done) {
        const part = await junkRuns(app, 5000, { state: 'approved' });
        await junkEvents(app, part.map(j => junkProposal(j)));
        written += part.length;
      }
    })();
    try {
      await until(() => written >= 20_000, 300_000);
      note(`${label}_approval_to_execution_live_flood`, { ...await approvals(idx), junk_approved_written: written });
    } finally { done = true; await flooding; }
  });
});

(PHASE === 'recover' ? describe : describe.skip)('recover phase: on the flood already there', () => {
  it('recover-runs: dry run <= 5 min, apply <= 10 min', async () => {
    await app.end(); // --apply refuses while the gateway's login is connected
    const [dryMs, dry] = await time(() => recoverRuns(admin, config.auditHmacKeys, { apply: false }));
    const [applyMs, r] = await time(() => recoverRuns(admin, config.auditHmacKeys, { apply: true, expectJunk: dry.junkFingerprint, allowFailedVerification: true }));
    note(`${STARTUP_LABEL}_recover_runs`, { junk: dry.junk, genuine: dry.genuine, dry_ms: Math.round(dryMs), apply_ms: Math.round(applyMs) });
    expect(dry.junk).toBeGreaterThanOrEqual(N_JUNK + N_BACKGROUND);
    expect(r.applied).toBe(true);
    expect(dryMs).toBeLessThanOrEqual(5 * 60_000);
    expect(applyMs).toBeLessThanOrEqual(10 * 60_000);
  });
});

(PHASE === 'startup' ? describe : describe.skip)('startup phase: on the flood already there', () => {
  it(`startup with ${N_JUNK} junk rows and events (${STARTUP_LABEL}): <= 90 s`, async () => {
    // The data the seed phase left, unchanged.
    const { rows } = await admin.query<{ runs: string; proposed: string; vacuumed: boolean }>(
      `SELECT (SELECT count(*) FROM action_runs WHERE current_state = 'pending_approval') AS runs,
              (SELECT count(*) FROM audit_events WHERE event_type = 'proposed') AS proposed,
              (SELECT last_vacuum IS NOT NULL OR last_autovacuum IS NOT NULL FROM pg_stat_user_tables WHERE relname = 'action_runs') AS vacuumed`);
    note(`${STARTUP_LABEL}_data`, { pending_rows: Number(rows[0]!.runs), proposed_events: Number(rows[0]!.proposed), action_runs_vacuumed_ever: rows[0]!.vacuumed });
    expect(Number(rows[0]!.runs)).toBe(N_GENUINE + N_JUNK);
    expect(Number(rows[0]!.proposed)).toBe(N_GENUINE + N_JUNK);
    const { ms } = await measureStartup(STARTUP_LABEL);
    await stopIndexes();
    expect(ms).toBeLessThanOrEqual(90_000);
  });
});
