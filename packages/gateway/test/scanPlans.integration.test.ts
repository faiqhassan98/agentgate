/**
 * Every query that pages or counts action_runs by state or id costs what it returns,
 * whatever the planner's statistics say (src/db/orderedScan.ts), and so does every query
 * these paths send to audit_events (EVENT_QUERIES). Each path below is run for real, on a
 * pool that records the plan of each query it sends to either table
 * (test/helpers/explain.ts), under four sets of statistics on both:
 *  - none: the table was never analyzed (as after a flood with autovacuum behind);
 *  - restored: the row count is known, nothing about the columns (as after pg_restore);
 *  - stale: analyzed while every working state and every 'proposed' event was rare, then
 *    flooded;
 *  - fresh: analyzed after the flood.
 */
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { insertRawRun, seedRun, seedRunTx, type SeededRun } from './helpers/seedRuns';
import { junkEvents, junkRuns } from './helpers/junk';
import { explainingPool, readsTable, type Explained, type ScannedTable } from './helpers/explain';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import { chainedEventFromRow } from '../src/audit/chain';
import { loadRunView, proveExecution, VIEW_ROW_COLUMNS, type EventRow, type ViewRow } from '../src/audit/proof';
import { checkProposals, ProposalVerdicts, walkVerified } from '../src/audit/proposals';
import { RunIndex, WORKING_STATES } from '../src/runIndex';
import { computeHidden } from '../src/runIndex/hidden';
import { setLocalEventSink } from '../src/runIndex/localEvents';
import { createEvidenceService } from '../src/services/EvidenceService';
import { resetHiddenCounts_TEST_ONLY } from '../src/routes/runs';
import { claimAndRun, eligibleRuns, type ExecutorConfig } from '../src/executor/worker';
import { purgeExpiredOutputs, purgeTerminalRuns, sweepExpiredApprovals, sweepNeverClaimed, sweepStaleExecuting } from '../src/sweeper';
import { applyEventTx } from '../src/state-machine/repository';
import { findProposedRun } from '../src/services/ActionService';
import { recoverRuns } from '../src/cli/recover-runs';
import { registerAuditKeys } from '../src/cli/register-audit-keys';

jest.setTimeout(300_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'plans-app-pw-not-a-secret';
const APPROVER_TOKEN = 'plans-approver-token-that-is-32-ch!';
/** Junk rows per flooded state: enough that reading a whole state is never the cheapest honest plan for a page. */
const FLOOD = 25_000;
/**
 * Junk 'proposed' events, naming runs that don't exist: enough that reading the whole log is
 * never the cheapest honest plan for the events of a few runs, or of a short range of seqs.
 * (For 1,000 runs at once it still is: docs/operations.md, "Planner statistics".)
 */
const EVENT_FLOOD = 100_000;
/** Events the index has not followed yet, where a path needs some. */
const BEHIND = 2_000;

const { pool: admin, plans: adminPlans } = explainingPool({ connectionString: DB_URL, max: 4 });
const seeder = new Pool({ connectionString: DB_URL, max: 1 });
let app: Pool;
let plans: Explained[] = [];
let config: GatewayConfig;
let catalog: ToolCatalog;
let genuine: SeededRun[] = [];
/** Due for deletion, but inside the database's minimum retention: more than a purge's batch. */
let young: string[] = [];

/** Junk events, each naming a run that doesn't exist. */
const someEvents = (n: number, type: string) => Array.from({ length: n }, () => ({
  runId: randomUUID(), type, metadata: { correlation_id: randomUUID(), idempotency_key: randomUUID() },
}));

function openApp(): void {
  const u = new URL(DB_URL);
  ({ pool: app, plans } = explainingPool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 6 }));
}

// ── The statistics ────────────────────────────────────────────────────────────

const SCANNED = `('public.action_runs'::regclass, 'public.audit_events'::regclass)`;
const indexesOf = (column: string) => `${column} IN (SELECT indexrelid FROM pg_index WHERE indrelid IN ${SCANNED})`;
const TABLE_AND_INDEXES = `(oid IN ${SCANNED} OR ${indexesOf('oid')})`;
// An index on an expression has statistics of its own.
const noColumnStatistics = () => admin.query(`DELETE FROM pg_catalog.pg_statistic WHERE starelid IN ${SCANNED} OR ${indexesOf('starelid')}`);

const STATISTICS: Array<[string, () => Promise<unknown>]> = [
  ['stale', async () => undefined], // as beforeAll leaves it
  ['fresh', () => admin.query('ANALYZE action_runs, audit_events')],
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
  await admin.query('ALTER TABLE audit_events SET (autovacuum_enabled = false)');
  await junkRuns(app, 5000, { state: 'blocked', retention: 'none' });
  await junkRuns(app, 5000, { state: 'blocked', retention: 'year9999' });
  young = await rawFinished(20, '5 days', '20 days');
  for (const state of ['pending_approval', 'pending_approval', 'approved', 'outcome_unknown'] as const) {
    genuine.push(await seedRun(admin, config, { state, actorId: 'plans-agent', approvedBy: 'plans-approver', ttlSeconds: 86_400 }));
  }
  await registerAuditKeys(admin, config.auditHmacKeys);
  await junkEvents(app, someEvents(5000, 'detail_viewed'));
  await admin.query('ANALYZE action_runs, audit_events'); // every working state is rare, and so are 'proposed' events
  for (const state of ['pending_approval', 'approved', 'executing', 'outcome_unknown'] as const) await junkRuns(app, FLOOD, { state });
  await junkEvents(app, someEvents(EVENT_FLOOD, 'proposed'));
  // One the History list finds on its first page.
  genuine.push(await seedRun(admin, config, { state: 'approved', actorId: 'plans-agent', approvedBy: 'plans-approver', ttlSeconds: 86_400 }));
});
afterAll(async () => { setLocalEventSink(null); await app?.end(); await seeder.end(); await admin.end(); });

// ── The paths ─────────────────────────────────────────────────────────────────

/** Finished rows past their deletion date for `due`, finished `finished` ago (past the triggers: no genuine path gives these times). */
async function rawFinished(n: number, due: string, finished: string): Promise<string[]> {
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    out.push((await insertRawRun(seeder,
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, retention_delete_at, terminal_at)
       VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'test_write', 'write', 'plans-purged', repeat('a', 64), 'blocked', 2,
               clock_timestamp() - $1::interval, clock_timestamp() - $2::interval)
       RETURNING id, correlation_id`, [due, finished])).id);
  }
  return out;
}

/** `n` executed runs of `agent`, one after the other: 3 events each. On a pool of its own, so seeding isn't explained. */
async function seedExported(agent: string, n: number): Promise<void> {
  const c = await seeder.connect();
  try {
    await c.query('BEGIN');
    for (let i = 0; i < n; i++) genuine.push(await seedRunTx(c, config, { state: 'executed', actorId: agent }));
    await c.query('COMMIT');
  } finally { c.release(); }
}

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

const EVENTS_BY_SEQ = /^audit_events_pkey$/;
/** An index with the run right first. */
const EVENTS_BY_RUN = /^(audit_events_run_type_seq|idx_audit_events_run_seq)$/;
const SEQ_RANGE = /seq_no >=? .*seq_no <=? /;
const SEQ_LIST = /seq_no = /;
const RUN_COND = /action_run_id = /;
const bySeqList = { index: EVENTS_BY_SEQ, cond: SEQ_LIST };
const bySeqRange = { index: EVENTS_BY_SEQ, cond: SEQ_RANGE };
const byRun = { index: EVENTS_BY_RUN, cond: RUN_COND };
/** One step into the index, to the run's first event of a type: no other index can give that order. */
const firstOfRun = { index: /^audit_events_run_type_seq$/, cond: /^\(ROW\(action_run_id, (event_type|\(event_type\)::text), seq_no\) > ROW\(r\.id, 'proposed'::text, / };

/**
 * Every audit_events query the paths send, by its text, with the index it must read and what
 * that index must be asked for. The index by name: audit_events_proposed_idem (every
 * 'proposed' event, by actor and key) takes a range of seq_no as its condition too, and is
 * read whole for it. What these find is bounded (a span of seqs, a list of seqs or runs), so
 * a bitmap scan of it, and sorting it, are fine.
 */
const EVENT_QUERIES = {
  // The hidden count: the event at the watermark, and the proposals of the next RECENT_SPAN events.
  hiddenCount: { sql: /^SELECT \(SELECT string_agg\(r\.id::text.* AS w_hash, .* AS recent$/, scans: [bySeqList, bySeqRange] },
  // The follower.
  followerWatermark: { sql: /^SELECT h\.seq_no AS head_seq, \(SELECT e\.event_hash/, scans: [bySeqList] },
  followerRange: { sql: /WHERE seq_no > \$1::bigint AND seq_no <= \$2::bigint AND event_type = ANY/, scans: [bySeqRange] },
  followerEnd: { sql: /^SELECT event_hash FROM public\.audit_events WHERE seq_no = \$1::bigint$/, scans: [bySeqList] },
  ownEvents: { sql: /^SELECT h\.seq_no AS head, e\.seq_no, e\.event_hash/, scans: [bySeqList] },
  // Proposal checks, and loading located events (every path).
  firstProposed: { sql: /CROSS JOIN LATERAL \(SELECT action_run_id, event_type, seq_no, byte_size FROM public\.audit_events WHERE \(action_run_id, event_type, seq_no\) > \(r\.id, 'proposed', 0::bigint\) ORDER BY action_run_id, event_type, seq_no LIMIT 1\)/, scans: [firstOfRun] },
  load: { sql: /FROM public\.audit_events WHERE seq_no = ANY\(\$1::bigint\[\]\)$/, scans: [bySeqList] },
  // Run views and proofs.
  ofRun: { sql: /WHERE action_run_id = \$1 AND event_type = ANY\(\$2::text\[\]\) AND seq_no > \$3::bigint OFFSET 0/, scans: [byRun] },
  ofRuns: { sql: /WHERE action_run_id = ANY\(\$1::uuid\[\]\) AND event_type = ANY\(\$2::text\[\]\) AND seq_no > \$3::bigint OFFSET 0/, scans: [byRun] },
  neighbours: { sql: /^SELECT h\.seq_no AS head_seq, h\.event_hash AS head_hash/, scans: [bySeqList] },
  // Exports, and the audit writer.
  // (Either form: with all runs in one condition, PostgreSQL reads the whole log for 100 runs when it has no column statistics.)
  exportRuns: { sql: /WHERE action_run_id = (ANY\(\$1::uuid\[\]\)|r\.id) AND seq_no > \$2::bigint/, scans: [byRun] },
  exportWindow: { sql: /WHERE seq_no BETWEEN \$1::bigint AND \$2::bigint AND seq_no > \$3::bigint OFFSET 0/, scans: [bySeqRange] },
  exportKeyIds: { sql: /AS kid FROM unnest\(\$1::uuid\[\]\).* WHERE action_run_id = r\.id AND event_type = 'proposed' ORDER BY seq_no LIMIT 1\)/, scans: [byRun] },
  writerHead: { sql: /^SELECT clock_timestamp\(\) AS db_now, .* LEFT JOIN audit_events e ON e\.seq_no = \$1::bigint$/, scans: [bySeqList] },
} satisfies Record<string, { sql: RegExp; scans: Array<{ index: RegExp; cond: RegExp }> }>;
type EventQuery = keyof typeof EVENT_QUERIES;

interface Path {
  name: string;
  run: () => Promise<unknown>;
  /** The audit_events queries it must send (whatever it sends must be in EVENT_QUERIES). */
  events?: EventQuery[];
  /** The index for each kind of query the path sends (by its text). Every action_runs query must match one, every one must occur. */
  expect: Array<{ sql: RegExp; index: RegExp; /** A lookup of a bounded list of ids (the index condition names them): a bitmap scan of them, and sorting them, are fine. */ byIds?: true; /** The index gives the time order; equal times are ordered by id in an Incremental Sort. */ incremental?: true; wholeTable?: true; /** Exactly these scans. */ scans?: Array<{ index: RegExp; cond: RegExp }> }>;
  /** Sent on the admin pool (recover-runs). */
  admin?: true;
}

/** The idempotency lookup for one (actor, key), in a transaction as propose() runs it, remembering nothing. */
async function lookUp(actor: string, key: string): Promise<string | null> {
  const c = await app.connect();
  try {
    await c.query('BEGIN');
    const r = await findProposedRun(c, config, actor, key, { genuine: verdicts(), junk: verdicts() });
    await c.query('COMMIT');
    return r === null || r === 'key_missing' ? r : r.id;
  } finally { c.release(); }
}
/** Junk rows under one (actor, key), no two with the same tag: more than the lookup reads at first. */
async function squat(actor: string, key: string, n: number): Promise<void> {
  await seeder.query(
    `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at, idem_tag)
     SELECT $1, gen_random_uuid()::text, 'test_write', 'write', $2, repeat('c', 64), 'proposed', 2, clock_timestamp() + interval '1 hour',
            CASE WHEN g % 2 = 0 THEN md5(random()::text) || md5(random()::text) END
       FROM generate_series(1, $3::int) g`, [key, actor, n]);
}
const BY_PAIR = /^action_runs_idempotency$/;
const pairOrdered = { sql: /AND idempotency_key = \$2 ORDER BY idem_tag LIMIT/, index: BY_PAIR };
const byTag = { sql: /AND idempotency_key = \$2 AND idem_tag = \$3$/, index: BY_PAIR };
const pairCursor = { sql: /^DECLARE pair_rows NO SCROLL CURSOR FOR SELECT/, index: BY_PAIR };
const rowById = { sql: /FROM action_runs WHERE id = \$1$/, index: BY_ID, byIds: true } as const;

const rowsById = { sql: /WHERE (ar\.)?id = ANY\(\$1::uuid\[\]\)/, index: BY_ID, byIds: true } as const;

const PATHS: Path[] = [
  {
    name: 'index build and reconcile',
    run: async () => { const idx = await builtIndex(); await idx.reconcileStep(); await idx.stop(); },
    expect: [{ sql: /current_state = \$2 AND id > \$1::uuid/, index: BY_STATE_ID }],
    events: ['firstProposed', 'load', 'ofRuns'],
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
    events: ['hiddenCount', 'ofRuns', 'load'],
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
    events: ['hiddenCount'],
  },
  {
    name: 'hidden count, with proposals the index has not followed yet',
    run: async () => {
      const idx = await builtIndex();
      await junkEvents(app, someEvents(BEHIND, 'proposed'));
      plans.length = 0;
      await computeHidden(app, idx, 'pending_approval', { keys: config.auditHmacKeys, capOverHinted: 100, verdicts: verdicts() });
      await idx.stop();
    },
    expect: [{ sql: /string_agg/, index: BY_STATE_CREATED }],
    events: ['hiddenCount'],
  },
  {
    name: 'follower: the events after the watermark, this instance\'s own events, finished runs',
    run: async () => {
      const idx = await builtIndex();
      await junkEvents(app, someEvents(BEHIND, 'proposed'));
      plans.length = 0;
      expect(await idx.catchUp(60_000)).toBe(true);
      const { rows: [own] } = await admin.query<EventRow>('SELECT * FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no LIMIT 1', [genuine[0]!.id]);
      idx.noteLocal([chainedEventFromRow(own!)]);
      await idx.freshen();
      // 100 entries, not the 1,000 a pass can check: for those, without column statistics, reading a log as small as
      // this one is the cheapest plan. It stops being that at about 200,000 events (docs/operations.md).
      for (const id of ids(100)) idx.store.addFromRead(id, { state: 'approved', claimed: false, createdUs: 0, updatedUs: 0, ttlUs: null }, idx.store.nextStamp());
      await idx.reconcileStep();
      await idx.stop();
    },
    expect: [{ sql: /current_state = \$2 AND id > \$1::uuid/, index: BY_STATE_ID }, rowsById],
    events: ['followerWatermark', 'followerRange', 'followerEnd', 'load', 'ownEvents', 'ofRuns'],
  },
  {
    name: 'run views: a full page',
    run: () => list('state=approved&include_unverified=true&sort=updated_at_desc&limit=100'),
    expect: [{ sql: /payload_hash/, index: BY_STATE_UPDATED }],
    events: ['ofRuns'],
  },
  {
    name: 'run views: one run',
    run: async () => {
      const { rows: [row] } = await app.query<ViewRow>(`SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = ANY($1::uuid[])`, [[genuine[2]!.id]]);
      expect((await loadRunView(app, config.auditHmacKeys, row!, 'plans')).ok).toBe(true);
    },
    expect: [rowsById],
    events: ['ofRun', 'load'],
  },
  {
    name: 'run views: the executor\'s proof of one run',
    run: async () => {
      const c = await app.connect();
      try {
        await c.query('BEGIN');
        const { rows: [row] } = await c.query<ViewRow & { now: Date }>(`SELECT ${VIEW_ROW_COLUMNS}, clock_timestamp() AS now FROM action_runs WHERE id = ANY($1::uuid[])`, [[genuine[2]!.id]]);
        expect((await proveExecution(c, config.auditHmacKeys, execConfig(), row!, 'approved', row!.now)).authorisation.kind).toBe('approval');
        await c.query('ROLLBACK');
      } finally { c.release(); }
    },
    expect: [rowsById],
    events: ['ofRun', 'load', 'neighbours'],
  },
  {
    name: 'queue page by walk, oldest first',
    run: () => twoPages('state=pending_approval&sort=created_at_asc'),
    expect: [
      { sql: /UNION ALL|FROM \(\(SELECT id, correlation_id, created_at/, index: BY_STATE_CREATED },
      { sql: /LIMIT 200001/, index: BY_STATE_CREATED }, rowsById,
    ],
    events: ['ofRuns', 'load'],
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
    events: ['exportKeyIds'],
  },
  ...[1, 100, 500].map((n): Path => ({
    name: `evidence export: ${n} genuine run${n === 1 ? '' : 's'}`,
    run: async () => {
      // A new agent each time: the export appends an event to its runs, which would put the whole flood in the next one's window.
      const agent = `plans-exported-${randomUUID()}`;
      await seedExported(agent, n);
      const now = Date.now();
      const bundle = await createEvidenceService(app, config).getAgentEvidence(agent, new Date(now - 86_400_000), new Date(now + 86_400_000), 'plans-approver');
      expect(typeof bundle === 'object' && 'runs' in bundle && bundle.runs.map(r => r.audit_events.length)).toEqual(Array(n).fill(4));
    },
    expect: [
      { sql: /WHERE actor_id = \$1 AND created_at >= \$2/, index: /^idx_action_runs_actor_created$/, incremental: true }, rowsById,
      { sql: /^SELECT octet_length\(execution_result::text\) AS size FROM action_runs WHERE id = \$1$/, index: BY_ID, byIds: true },
    ],
    events: ['firstProposed', 'exportRuns', 'exportWindow', 'load', 'writerHead'],
  })),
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
    run: async () => {
      await purgeExpiredOutputs(app, 100);
      // Due for longer than these, but inside the minimum retention (beforeAll): passed over, not in the way.
      const due = await rawFinished(5, '1 day', '40 days');
      expect(await purgeTerminalRuns(app, 30, 2)).toBe(5); // three batches
      const { rows } = await admin.query<{ id: string }>('SELECT id FROM action_runs WHERE id = ANY($1::uuid[])', [[...due, ...young]]);
      expect(rows.map(r => r.id).sort()).toEqual([...young].sort());
    },
    expect: [
      { sql: /^UPDATE action_runs SET result_encrypted/, index: /^action_runs_(result_expiry_idx|pkey)$/ },
      // The due runs, both conditions in the index (migration 033), then each by its id.
      { sql: /^DELETE FROM action_runs WHERE id IN/, index: /^action_runs_(retention_due|pkey)$/, scans: [
        { index: /^action_runs_retention_due$/, cond: /retention_delete_at <= .*terminal_at <= / }, { index: /^action_runs_pkey$/, cond: /\bid = / },
      ] },
    ],
  },
  {
    name: 'idempotency lookup: a genuine run, and a free key',
    run: async () => {
      expect(await lookUp('plans-agent', genuine[0]!.idempotencyKey)).toBe(genuine[0]!.id);
      expect(await lookUp('plans-agent', randomUUID())).toBeNull();
    },
    expect: [pairOrdered, rowById],
    events: ['firstProposed', 'load'],
  },
  {
    name: 'idempotency lookup: 3,000 junk rows under the key',
    run: async () => {
      const actor = `plans-squatted-${randomUUID()}`;
      await squat(actor, 'squatted', 3000);
      plans.length = 0;
      expect(await lookUp(actor, 'squatted')).toBeNull();
    },
    expect: [pairOrdered, byTag, pairCursor],
    events: ['firstProposed'],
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
    events: ['writerHead'],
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

const scansOf = (p: Explained, table: ScannedTable) => p.scans.filter(s => s.table === table);
const describePlan = (p: Explained, table: ScannedTable) => scansOf(p, table).map(s => `${s.node}${s.index ? ` on ${s.uses.map(u => u.index).join(' and ')}` : ''}${s.sorted ? ' + Sort' : ''}${s.incremental ? ' + Incremental Sort' : ''}`).join(', ') || 'no scan';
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
    for (const p of got.filter(q => readsTable(q.sql, 'action_runs'))) {
      const want = path.expect.find(e => e.sql.test(p.sql));
      if (!want) { wrong.add(`not listed: ${p.sql}`); continue; }
      seen.add(want.sql);
      if (want.wholeTable) continue;
      const scans = scansOf(p, 'action_runs');
      const ok = scans.length > 0 && scans.every(i => i.index !== null && want.index.test(i.index) && (want.byIds
        ? ID_COND.test(i.cond)
        : ['Index Scan', 'Index Only Scan'].includes(i.node) && !i.sorted && (!i.incremental || want.incremental === true)));
      const exact = want.scans === undefined || (scans.length === want.scans.length
        && want.scans.every(w => scans.some(i => i.index !== null && w.index.test(i.index) && w.cond.test(i.cond))));
      if (!ok || !exact) wrong.add(`${describePlan(p, 'action_runs')}   for: ${p.sql.slice(0, 160)}`);
    }
    const seenEvents = new Set<string>();
    for (const p of got.filter(q => readsTable(q.sql, 'audit_events'))) {
      const [name, want] = Object.entries(EVENT_QUERIES).find(([, e]) => e.sql.test(p.sql)) ?? [];
      if (name === undefined || want === undefined) { wrong.add(`not listed: ${p.sql}`); continue; }
      seenEvents.add(name);
      const scans = scansOf(p, 'audit_events');
      const ok = scans.length === want.scans.length && want.scans.every(w => scans.some(i => i.uses.length > 0 && i.uses.every(u => w.index.test(u.index) && w.cond.test(u.cond))));
      if (!ok) wrong.add(`${name}: ${describePlan(p, 'audit_events')}   for: ${p.sql.slice(0, 160)}`);
    }
    expect([...wrong]).toEqual([]);
    for (const e of path.expect) expect({ sent: e.sql.source, seen: seen.has(e.sql) }).toEqual({ sent: e.sql.source, seen: true });
    expect([...seenEvents]).toEqual(expect.arrayContaining(path.events ?? []));
  });
});

// ── One run owns most of the log ──────────────────────────────────────────────

/**
 * What the login can bring about in a young database: few runs, and one of them named by
 * nearly every 'proposed' event, its genuine one far from the start of the log. PostgreSQL
 * then expects any run's first proposal within a few events, and read the log from its
 * start for it, with statistics that were right (and with orderedScan's settings too: the
 * primary key gives the order of seq_no).
 */
describe('one run named by most events', () => {
  const BEFORE = 20_000;
  const ON_IT = 60_000;
  let run: SeededRun;

  beforeAll(async () => {
    await app.end();
    await resetAndMigrate(admin);
    await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
    openApp();
    await admin.query('ALTER TABLE action_runs SET (autovacuum_enabled = false)');
    await admin.query('ALTER TABLE audit_events SET (autovacuum_enabled = false)');
    await junkEvents(app, Array.from({ length: BEFORE }, () => ({ runId: null, type: 'circuit_tripped', metadata: {} })));
    run = await seedRun(admin, config, { state: 'pending_approval', actorId: 'plans-agent', ttlSeconds: 86_400 });
    await admin.query('ANALYZE action_runs, audit_events');
    await junkEvents(app, Array.from({ length: ON_IT }, () => ({ runId: run.id, type: 'proposed', actor: 'plans-agent', metadata: { correlation_id: run.correlationId, idempotency_key: run.idempotencyKey } })));
  });

  describe.each(STATISTICS)('statistics: %s', (_statistics, set) => {
    beforeAll(async () => { await set(); });

    it.each([
      ['the idempotency lookup', async () => { expect(await lookUp('plans-agent', run.idempotencyKey)).toBe(run.id); }],
      ['a proposal check', async () => {
        const { verdict } = await checkProposals(app, config.auditHmacKeys, [{ id: run.id, correlation_id: run.correlationId }], { site: 'plans', verdicts: verdicts() });
        expect(verdict.get(run.id)).toBe(true);
      }],
    ])('%s finds the first proposal in one step', async (_name, look) => {
      plans.length = 0;
      await look();
      const first = plans.filter(p => EVENT_QUERIES.firstProposed.sql.test(p.sql));
      expect(first).toHaveLength(1);
      expect(first[0]!.scans.map(s => ({ index: s.index, cond: firstOfRun.cond.test(s.cond), sorted: s.sorted || s.incremental })))
        .toEqual([{ index: 'audit_events_run_type_seq', cond: true, sorted: false }]);
    });
  });
});
