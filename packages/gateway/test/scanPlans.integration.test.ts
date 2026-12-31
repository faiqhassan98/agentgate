/**
 * Every query that pages or counts action_runs by state or id costs what it returns,
 * whatever the planner's statistics say (src/db/orderedScan.ts). Each path below is run
 * for real, on a pool that records the plan of each action_runs query it sends
 * (test/helpers/explain.ts), under four sets of statistics:
 *  - none: the table was never analyzed (as after a flood with autovacuum behind);
 *  - restored: the row count is known, nothing about the columns (as after pg_restore);
 *  - stale: analyzed while every working state was rare, then flooded;
 *  - fresh: analyzed after the flood.
 */
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkRuns } from './helpers/junk';
import { explainingPool, type Explained } from './helpers/explain';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import { ProposalVerdicts, walkVerified } from '../src/audit/proposals';
import { RunIndex, WORKING_STATES } from '../src/runIndex';
import { computeHidden } from '../src/runIndex/hidden';
import { setLocalEventSink } from '../src/runIndex/localEvents';
import { createEvidenceService } from '../src/services/EvidenceService';
import { resetHiddenCounts_TEST_ONLY } from '../src/routes/runs';
import { claimAndRun, eligibleRuns, type ExecutorConfig } from '../src/executor/worker';
import { purgeExpiredOutputs, purgeTerminalRuns, sweepExpiredApprovals, sweepNeverClaimed, sweepStaleExecuting } from '../src/sweeper';
import { applyEventTx } from '../src/state-machine/repository';
import { recoverRuns } from '../src/cli/recover-runs';
import { registerAuditKeys } from '../src/cli/register-audit-keys';

jest.setTimeout(300_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'plans-app-pw-not-a-secret';
const APPROVER_TOKEN = 'plans-approver-token-that-is-32-ch!';
/** Junk rows per flooded state: enough that reading a whole state is never the cheapest honest plan for a page. */
const FLOOD = 25_000;

const { pool: admin, plans: adminPlans } = explainingPool({ connectionString: DB_URL, max: 4 });
let app: Pool;
let plans: Explained[] = [];
let config: GatewayConfig;
let catalog: ToolCatalog;
let genuine: SeededRun[] = [];

function openApp(): void {
  const u = new URL(DB_URL);
  ({ pool: app, plans } = explainingPool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 6 }));
}

// ── The statistics ────────────────────────────────────────────────────────────

const TABLE_AND_INDEXES = `(oid = 'action_runs'::regclass OR oid IN (SELECT indexrelid FROM pg_index WHERE indrelid = 'action_runs'::regclass))`;
const noColumnStatistics = () => admin.query(`DELETE FROM pg_catalog.pg_statistic WHERE starelid = 'public.action_runs'::regclass`);

const STATISTICS: Array<[string, () => Promise<unknown>]> = [
  ['stale', async () => undefined], // as beforeAll leaves it
  ['fresh', () => admin.query('ANALYZE action_runs')],
  ['restored', noColumnStatistics],
  ['none', async () => {
    await noColumnStatistics();
    // What pg_class holds for a table never analyzed or vacuumed.
    await admin.query(`UPDATE pg_catalog.pg_class SET reltuples = CASE WHEN relkind = 'r' THEN -1 ELSE 0 END, relpages = CASE WHEN relkind = 'r' THEN 0 ELSE 1 END, relallvisible = 0
                        WHERE ${TABLE_AND_INDEXES}`);
  }],
];

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'plans-agent', AGENT_TOKEN: 'plans-agent-token-that-is-32-chars!',
    APPROVER_ID: 'plans-approver', APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:plans-audit-key-that-is-32-chars!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'plans-redaction-key-that-32-chars!', EXECUTOR_ENABLED: 'false',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;

  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  openApp();
  // Autovacuum would change the statistics under the test.
  await admin.query('ALTER TABLE action_runs SET (autovacuum_enabled = false)');
  await junkRuns(app, 5000, { state: 'blocked', retention: 'none' });
  for (const state of ['pending_approval', 'pending_approval', 'approved', 'outcome_unknown'] as const) {
    genuine.push(await seedRun(admin, config, { state, actorId: 'plans-agent', approvedBy: 'plans-approver', ttlSeconds: 86_400 }));
  }
  await registerAuditKeys(admin, config.auditHmacKeys);
  await admin.query('ANALYZE action_runs'); // every working state is rare
  for (const state of ['pending_approval', 'approved', 'executing', 'outcome_unknown'] as const) await junkRuns(app, FLOOD, { state });
  // One the History list finds on its first page.
  genuine.push(await seedRun(admin, config, { state: 'approved', actorId: 'plans-agent', approvedBy: 'plans-approver', ttlSeconds: 86_400 }));
});
afterAll(async () => { setLocalEventSink(null); await app?.end(); await admin.end(); });

// ── The paths ─────────────────────────────────────────────────────────────────

const execConfig = (runIndex?: RunIndex): ExecutorConfig => ({
  payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
  retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
  resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
  approverId: config.approverId, executionWindowSecs: config.executionWindowSecs, ...(runIndex ? { runIndex } : {}),
});
const verdicts = () => new ProposalVerdicts();
const ids = (n: number) => Array.from({ length: n }, () => randomUUID());

async function list(query: string): Promise<{ next_cursor: string | null }> {
  resetHiddenCounts_TEST_ONLY();
  const http = createApp(config, app, catalog);
  try {
    const res = await request(http).get(`/runs?${query}`).set('Authorization', `Bearer ${APPROVER_TOKEN}`);
    expect(res.status).toBe(200);
    return res.body as { next_cursor: string | null };
  } finally { http.stop(); }
}
async function twoPages(query: string): Promise<void> {
  const { next_cursor } = await list(`${query}&limit=1`);
  expect(next_cursor).not.toBeNull();
  await list(`${query}&limit=1&cursor=${encodeURIComponent(next_cursor!)}`);
}

async function builtIndex(opts: Partial<ConstructorParameters<typeof RunIndex>[1]> = {}): Promise<RunIndex> {
  const idx = new RunIndex(app, {
    keys: config.auditHmacKeys, warnEntries: 100_000, verdicts: verdicts(),
    followIntervalMs: 3_600_000, refreshMs: 3_600_000, reconcileIntervalMs: 3_600_000, ...opts,
  });
  idx.start();
  setLocalEventSink(null);
  for (const end = Date.now() + 120_000; idx.indexState !== 'ready';) {
    if (Date.now() > end) throw new Error('the index was not built in time');
    await new Promise(r => setTimeout(r, 20));
  }
  return idx;
}

/** A run index that names `n` runs that don't exist: the sweep's and the executor's row queries run and find nothing. */
const naming = (n: number) => ({
  firstBuild: false, freshen: async () => undefined, sweepCandidates: async () => ids(n),
  executorCandidates: () => ({ approved: ids(n), executing: ids(n) }),
}) as unknown as RunIndex;
const sweepConfig = (runIndex?: RunIndex) => ({ ...config, ...(runIndex ? { runIndex } : {}) });

const BY_STATE_ID = /^action_runs_(state_id|executor_approved_idx)$/;
const BY_STATE_CREATED = /^action_runs_state_created$/;
const BY_STATE_UPDATED = /^action_runs_state_updated$/;
/** An index with the id right after what the query fixes: an id is one lookup. */
const BY_ID = /^action_runs_(pkey|state_id|executor_approved_idx)$/;

interface Path {
  name: string;
  run: () => Promise<unknown>;
  /** The index for each kind of query the path sends (by its text). Every action_runs query must match one, every one must occur. */
  expect: Array<{ sql: RegExp; index: RegExp; /** A lookup of a bounded list of ids (the index condition names them): a bitmap scan of them, and sorting them, are fine. */ byIds?: true; /** The index gives the time order; equal times are ordered by id in an Incremental Sort. */ incremental?: true; wholeTable?: true }>;
  /** Sent on the admin pool (recover-runs). */
  admin?: true;
}

const rowsById = { sql: /WHERE (ar\.)?id = ANY\(\$1::uuid\[\]\)/, index: BY_ID, byIds: true } as const;

const PATHS: Path[] = [
  {
    name: 'index build and reconcile',
    run: async () => { const idx = await builtIndex(); await idx.reconcileStep(); await idx.stop(); },
    expect: [{ sql: /current_state = \$2 AND id > \$1::uuid/, index: BY_STATE_ID }],
  },
  {
    name: 'index: reading rows by id',
    run: async () => { const idx = await builtIndex(); plans.length = 0; await idx.readRows([...genuine.map(g => g.id), ...ids(300)]); await idx.stop(); },
    expect: [rowsById],
  },
  {
    name: 'walk: every working state',
    run: async () => { for (const st of WORKING_STATES) await walkVerified(app, config.auditHmacKeys, st, '', [], 25, { site: 'plans', verdicts: verdicts() }); },
    expect: [{ sql: /current_state = \$2 AND id > \$1::uuid/, index: BY_STATE_ID }],
  },
  {
    name: 'queue page and hidden count (run index)',
    run: async () => {
      const idx = await builtIndex();
      plans.length = 0;
      resetHiddenCounts_TEST_ONLY();
      const http = createApp(config, app, catalog, undefined, undefined, undefined, { runIndex: idx });
      try {
        const res = await request(http).get('/runs?state=pending_approval').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
        expect(res.status).toBe(200);
        expect(res.body.runs).toHaveLength(2);
      } finally { http.stop(); await idx.stop(); }
    },
    expect: [rowsById, { sql: /string_agg/, index: BY_STATE_CREATED }],
  },
  {
    name: 'hidden count of a rare state (run index)',
    run: async () => {
      const idx = await builtIndex();
      plans.length = 0;
      await computeHidden(app, idx, 'outcome_unknown', { keys: config.auditHmacKeys, capOverHinted: 100, verdicts: verdicts() });
      await idx.stop();
    },
    expect: [{ sql: /string_agg/, index: BY_STATE_CREATED }],
  },
  {
    name: 'queue page by walk, oldest first',
    run: () => twoPages('state=pending_approval&sort=created_at_asc'),
    expect: [
      { sql: /UNION ALL|FROM \(\(SELECT id, correlation_id, created_at/, index: BY_STATE_CREATED },
      { sql: /LIMIT 200001/, index: BY_STATE_CREATED }, rowsById,
    ],
  },
  {
    name: 'History (several states), newest change first',
    run: () => list('state=blocked,approved,outcome_unknown,executed&sort=updated_at_desc&limit=1'),
    expect: [
      { sql: /UNION ALL/, index: BY_STATE_UPDATED },
      { sql: /LIMIT 200001/, index: BY_STATE_CREATED }, rowsById,
    ],
  },
  {
    name: 'list with include_unverified, one state',
    run: () => twoPages('state=pending_approval&include_unverified=true&sort=created_at_asc'),
    expect: [{ sql: /payload_hash/, index: BY_STATE_CREATED }],
  },
  {
    name: 'list with include_unverified, several states',
    run: () => twoPages('state=blocked,approved,executed&include_unverified=true&sort=updated_at_desc'),
    expect: [{ sql: /payload_hash/, index: BY_STATE_UPDATED }],
  },
  {
    name: 'evidence export: an agent\'s runs, page by page',
    run: async () => {
      const now = Date.now();
      await createEvidenceService(app, config).getAgentEvidence('junk-agent', new Date(now - 86_400_000), new Date(now + 86_400_000), 'plans-approver');
    },
    expect: [{ sql: /WHERE actor_id = \$1 AND created_at >= \$2/, index: /^idx_action_runs_actor_created$/, incremental: true }],
  },
  {
    name: 'executor: the walk',
    run: () => eligibleRuns(app, execConfig(), 6),
    expect: [{ sql: /current_state = \$2 AND id > \$1::uuid/, index: BY_STATE_ID }],
  },
  {
    name: 'executor: claiming',
    run: async () => {
      for (const n of [1, 500]) expect(await claimAndRun(app, execConfig(naming(n)), catalog, { call: async () => { throw new Error('not reached'); } })).toBe(false);
    },
    expect: [{ sql: /FOR UPDATE OF ar SKIP LOCKED/, index: BY_ID, byIds: true }],
  },
  {
    name: 'sweeper: the walks',
    run: async () => { for (const sweep of [sweepExpiredApprovals, sweepNeverClaimed, sweepStaleExecuting]) expect(await sweep(app, sweepConfig())).toBe(0); },
    expect: [{ sql: /current_state = \$2 AND id > \$1::uuid/, index: BY_STATE_ID }],
  },
  {
    name: 'sweeper: picking a row',
    run: async () => {
      for (const n of [1, 500]) for (const sweep of [sweepExpiredApprovals, sweepNeverClaimed, sweepStaleExecuting]) expect(await sweep(app, sweepConfig(naming(n)))).toBe(0);
    },
    expect: [{ sql: /FOR UPDATE SKIP LOCKED/, index: BY_ID, byIds: true }],
  },
  {
    name: 'sweeper: the purges',
    run: async () => { await purgeExpiredOutputs(app, 100); await purgeTerminalRuns(app, 30, 100); },
    expect: [
      { sql: /^UPDATE action_runs SET result_encrypted/, index: /^action_runs_(result_expiry_idx|pkey)$/ },
      // No index serves retention_delete_at: whatever the statistics, this reads every finished
      // run until it finds a batch (docs/operations.md, "Planner statistics").
      { sql: /^WITH deleted AS \( DELETE FROM action_runs/, index: /^/, wholeTable: true },
    ],
  },
  {
    name: 'one run changing state',
    run: async () => {
      const c = await app.connect();
      try {
        for (const [run, ev] of [
          [genuine[0]!, { type: 'approve', approverId: 'plans-approver', payloadHash: genuine[0]!.hash }],
          [genuine[2]!, { type: 'start_execution', payloadHash: genuine[2]!.hash }],
        ] as const) {
          await c.query('BEGIN');
          expect((await applyEventTx(c, run.id, ev, config)).ok).toBe(true);
          await c.query('ROLLBACK');
        }
      } finally { c.release(); }
    },
    expect: [{ sql: /WHERE id = \$\d/, index: BY_ID, byIds: true }],
  },
  {
    name: 'recover-runs: dry run, then --apply up to its commit (rolled back)',
    admin: true,
    run: async () => {
      await app.end(); // --apply refuses while the gateway's login is connected
      try {
        const dry = await recoverRuns(admin, config.auditHmacKeys, { apply: false });
        expect(dry.genuine).toBe(genuine.length);
        // A breaker row added after the deletes fails the final check, so everything is rolled back.
        await expect(recoverRuns(admin, config.auditHmacKeys, { apply: true, expectJunk: dry.junkFingerprint },
          { afterEnable: async c => { await c.query(`INSERT INTO circuit_breaker (tool_name) VALUES ('plans')`); } })).rejects.toThrow('final check failed');
      } finally { openApp(); }
    },
    expect: [
      { sql: /WHERE id > \$1::uuid ORDER BY id/, index: BY_ID }, rowsById,
      { sql: /^DELETE FROM action_runs WHERE id = ANY/, index: BY_ID, byIds: true },
      { sql: /^SELECT count\(\*\)::int AS n FROM action_runs WHERE id = ANY/, index: BY_ID, byIds: true },
      // The rows left, counted once: the whole table, however it is read.
      { sql: /^SELECT \(SELECT count\(\*\)::int FROM action_runs\)/, index: /^/, wholeTable: true },
    ],
  },
];

const describePlan = (p: Explained) => p.scans.map(s => `${s.node}${s.index ? ` on ${s.index}` : ''}${s.sorted ? ' + Sort' : ''}${s.incremental ? ' + Incremental Sort' : ''}`).join(', ') || 'no scan';
const ID_COND = /\bid = (ANY )?\(?/;

describe.each(STATISTICS)('statistics: %s', (_statistics, set) => {
  beforeAll(async () => { await set(); });

  it.each(PATHS.map(p => [p.name, p] as const))('%s', async (_n, path) => {
    adminPlans.length = 0;
    plans.length = 0;
    await path.run();
    const got = [...(path.admin ? adminPlans : plans)];
    const wrong = new Set<string>();
    const seen = new Set<RegExp>();
    for (const p of got) {
      const want = path.expect.find(e => e.sql.test(p.sql));
      if (!want) { wrong.add(`not listed: ${p.sql}`); continue; }
      seen.add(want.sql);
      if (want.wholeTable) continue;
      const ok = p.scans.length > 0 && p.scans.every(i => i.index !== null && want.index.test(i.index) && (want.byIds
        ? ID_COND.test(i.cond)
        : ['Index Scan', 'Index Only Scan'].includes(i.node) && !i.sorted && (!i.incremental || want.incremental === true)));
      if (!ok) wrong.add(`${describePlan(p)}   for: ${p.sql.slice(0, 160)}`);
    }
    expect([...wrong]).toEqual([]);
    for (const e of path.expect) expect({ sent: e.sql.source, seen: seen.has(e.sql) }).toEqual({ sent: e.sql.source, seen: true });
  });
});
