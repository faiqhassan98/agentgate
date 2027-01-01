/**
 * The per-agent limits (flood guard, escalation cap, grind cap, mismatch cap) count what an
 * agent did in the last minutes. Each count must cost what is in its window, however long
 * the agent's history is, and whatever the planner's statistics say.
 *
 * Up to d537abc the window was compared with clock_timestamp() for every row, which no index
 * can use: every request read all of the agent's runs and 'escalated' events. Junk events
 * can't be deleted, so that outlived the rotation of a stolen database login.
 *
 * "Rows read" runs the real paths on a pool that records each query's plan and the rows it
 * read (EXPLAIN ANALYZE). "The edge of each window" gives the same answers on d537abc.
 */
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Pool, type PoolClient } from 'pg';
import { adminSeed } from './helpers/adminSeed';
import { explainingPool, type Explained } from './helpers/explain';
import { junkEvents, junkRuns } from './helpers/junk';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createPolicyEngine } from '../src/policy/engine';
import {
  ESCALATION_CAP, ESCALATION_WINDOW_MS, GRIND_CAP, GRIND_WINDOW_MS,
  MISMATCH_CAP, MISMATCH_WINDOW_MS, PRE_CHECK_CAP, PRE_CHECK_WINDOW_MS,
} from '../src/policy/limits';
import { escalationCapRule } from '../src/policy/rules/escalationCap';
import { createActionService } from '../src/services/ActionService';
import type { ProposeResult } from '../src/services/types';
import { loadCatalog } from '../src/tools/catalog';
import type { ActionClass } from '../src/tools/registry';

jest.setTimeout(300_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'limits-app-pw-not-a-secret';
/** Old rows per kind: far more than any cap, and most of each table. */
const OLD_RUNS = 60_000;
const OLD_EVENTS = 30_000;
const HOUR = 3600;

const admin = new Pool({ connectionString: DB_URL, max: 4 });
const { catalog } = loadCatalog(join(__dirname, 'fixtures', 'tools.json'));
let app: Pool;
let plans: Explained[] = [];
let config: GatewayConfig;

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'limits-agent', AGENT_TOKEN: 'limits-agent-token-that-is-32-chars',
    APPROVER_ID: 'limits-approver', APPROVER_TOKEN: 'limits-approver-token-that-is-32-ch',
    AUDIT_HMAC_KEYS: 'k1:limits-audit-key-that-is-32-chars!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'5'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'limits-redaction-key-that-is-32-ch', EXECUTOR_ENABLED: 'false',
  });
  try { config = loadConfig(); } finally { process.env = saved; }

  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  ({ pool: app, plans } = explainingPool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 }, { analyze: true }));
  // Autovacuum would change the statistics under the test.
  await admin.query('ALTER TABLE action_runs SET (autovacuum_enabled = false)');
  await admin.query('ALTER TABLE audit_events SET (autovacuum_enabled = false)');
});
afterAll(async () => { await app?.end(); await admin.end(); });

// ── Helpers ───────────────────────────────────────────────────────────────────

const propose = (actorId: string, toolName: string, over: { key?: string; payload?: Record<string, unknown>; now?: Date } = {}): Promise<ProposeResult> => {
  const { now } = over;
  return createActionService(app, config, createPolicyEngine(config, catalog), catalog, now && { now: () => now })
    .propose({ actorId, idempotencyKey: over.key ?? randomUUID(), toolName, payload: over.payload ?? {} });
};

/** The escalation and grind verdicts, in a transaction as the policy engine runs them. */
async function capRule(actorId: string, actionClass: ActionClass, now: Date | null): Promise<Record<string, string>> {
  const c: PoolClient = await app.connect();
  try {
    await c.query('BEGIN');
    const verdicts = await escalationCapRule(c, actorId, actionClass, now);
    await c.query('COMMIT');
    return Object.fromEntries(verdicts.map(v => [v.rule, v.outcome]));
  } finally { c.release(); }
}

/** The owner dates the runs: since migration 029 the login can't. `createdAt` may use g, the row's number. */
const runsAt = (actor: string, actionClass: string, n: number, createdAt: string, params: unknown[] = []) => adminSeed(admin,
  `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash,
                            current_state, risk_tier, ttl_expires_at, created_at)
   SELECT gen_random_uuid()::text, gen_random_uuid()::text, 'old', $1, $2, repeat('a', 64), 'blocked', 1,
          clock_timestamp() + interval '1 day', ${createdAt}
     FROM generate_series(1, $3::int) g`, [actionClass, actor, n, ...params]);

const junk = (actor: string, type: string, n: number, ageSeconds = 0) => junkEvents(app, Array.from({ length: n }, () => ({
  runId: randomUUID(), type, actor, metadata: { correlation_id: randomUUID(), idempotency_key: randomUUID() },
})), ageSeconds);

/** The five counts, recognised by what they filter on. */
const COUNTS = {
  preCheck: { sql: /FROM action_runs (?!.*action_class).*created_at >=/, index: 'idx_action_runs_actor_created', op: '>=' },
  grind: { sql: /FROM action_runs .*action_class.*created_at >/, index: 'idx_action_runs_actor_created', op: '>' },
  escalated: { sql: /event_type = 'escalated'.*created_at >/, index: 'idx_audit_events_actor_type_created', op: '>' },
  mismatch: { sql: /event_type = 'idempotency_mismatch' .*created_at >=/, index: 'idx_audit_events_actor_type_created', op: '>=' },
  mismatchCapped: { sql: /event_type = 'idempotency_mismatch_capped' .*created_at >=/, index: 'idx_audit_events_actor_type_created', op: '>=' },
} as const;
type Count = keyof typeof COUNTS;
const countsIn = (recorded: Explained[]) => recorded.flatMap(p =>
  /^SELECT count\(\*\)/i.test(p.sql) && /created_at/.test(p.sql) ? [{ name: (Object.keys(COUNTS) as Count[]).find(k => COUNTS[k].sql.test(p.sql)) ?? p.sql, scans: p.scans }] : []);
/** Rows each count read since `plans` was last emptied. */
const rowsRead = () => Object.fromEntries(countsIn(plans).map(c => [c.name, c.scans.reduce((n, s) => n + (s.read ?? NaN), 0)]));

// ── Rows read ─────────────────────────────────────────────────────────────────

const SCANNED = `('public.action_runs'::regclass, 'public.audit_events'::regclass)`;
const indexesOf = (column: string) => `${column} IN (SELECT indexrelid FROM pg_index WHERE indrelid IN ${SCANNED})`;
const noColumnStatistics = () => admin.query(`DELETE FROM pg_catalog.pg_statistic WHERE starelid IN ${SCANNED} OR ${indexesOf('starelid')}`);

const noStatistics = async (): Promise<void> => {
  await noColumnStatistics();
  await admin.query(`UPDATE pg_catalog.pg_class SET reltuples = CASE WHEN relkind = 'r' THEN -1 ELSE 0 END, relpages = CASE WHEN relkind = 'r' THEN 0 ELSE 1 END, relallvisible = 0
                      WHERE oid IN ${SCANNED} OR ${indexesOf('oid')}`);
};

/** In this order: each starts from what the one before left. */
const STATISTICS: Array<[string, () => Promise<unknown>]> = [
  ['stale (analyzed before the history)', async () => undefined], // as beforeAll leaves it
  ['fresh', () => admin.query('ANALYZE action_runs, audit_events')],
  ['fresh, vacuumed', async () => { await admin.query('VACUUM ANALYZE action_runs'); await admin.query('VACUUM ANALYZE audit_events'); }],
  ['missing for the columns (as after pg_restore)', noColumnStatistics],
  ['missing (never analyzed)', noStatistics],
];

describe('old history costs nothing', () => {
  // The same recent activity for all three; only what lies before the windows differs.
  const AGENTS = {
    'no history': 'limits-new',
    'old runs, nearly all reads': 'limits-reader',
    'old runs, all writes, and old junk events': 'limits-flooded',
  } as const;
  const KEY = 'limits-same-key';

  beforeAll(async () => {
    await runsAt('limits-other', 'write', 2000, `clock_timestamp() - interval '1 hour' - g * interval '1 second'`);
    await junk('limits-other', 'detail_viewed', 2000, HOUR);
    await admin.query('ANALYZE action_runs, audit_events'); // the 'stale' statistics

    const before = `clock_timestamp() - interval '11 minutes' - g * interval '1 second'`;
    await runsAt(AGENTS['old runs, nearly all reads'], 'read', OLD_RUNS, before);
    await runsAt(AGENTS['old runs, nearly all reads'], 'write', 5, before);
    await runsAt(AGENTS['old runs, all writes, and old junk events'], 'write', OLD_RUNS, before);
    for (const type of ['escalated', 'idempotency_mismatch', 'idempotency_mismatch_capped']) {
      await junk(AGENTS['old runs, all writes, and old junk events'], type, OLD_EVENTS, 11 * 60);
    }
    for (const actor of Object.values(AGENTS)) {
      expect(await propose(actor, 'test_read', { key: KEY })).toMatchObject({ kind: 'auto' });
      await junk(actor, 'idempotency_mismatch', MISMATCH_CAP);
      await junk(actor, 'idempotency_mismatch_capped', 1);
    }
  });

  describe.each(STATISTICS)('statistics: %s', (_name, set) => {
    beforeAll(async () => { await set(); });

    it('every count reads only its window, through the index', async () => {
      const read: Record<string, Record<string, number>> = {};
      const wrong: string[] = [];
      for (const [history, actor] of Object.entries(AGENTS)) {
        plans.length = 0;
        expect(await propose(actor, 'test_write', { payload: { x: 1 } })).toMatchObject({ kind: 'pending_approval' });
        expect(await propose(actor, 'test_read', { key: KEY, payload: { q: 2 } })).toMatchObject({ kind: 'idempotent_mismatch_capped' });
        // Two requests: the flood guard runs in both, and the last one counts.
        expect(countsIn(plans).map(c => c.name).sort()).toEqual(['escalated', 'grind', 'mismatch', 'mismatchCapped', 'preCheck', 'preCheck']);
        for (const { name, scans } of countsIn(plans)) {
          const { index, op } = COUNTS[name as Count];
          if (scans.length !== 1 || scans[0]!.index !== index || !scans[0]!.cond.includes(`created_at ${op} $`)) {
            wrong.push(`${history}: ${name}: ${scans.map(s => `${s.node} on ${s.index ?? 'no index'} ${s.cond}, ${s.read} rows`).join('; ')}`);
          }
        }
        read[history] = rowsRead();
      }
      expect(wrong).toEqual([]);
      const none = read['no history']!;
      expect(none['mismatch']).toBe(MISMATCH_CAP);
      expect(read).toEqual(Object.fromEntries(Object.keys(AGENTS).map(h => [h, none])));
    });
  });
});

describe('junk dated inside the window', () => {
  const ACTOR = 'limits-inside';
  const JUNK = 5000;

  it('counts, and is read at most once; once the window has passed it does neither', async () => {
    const key = randomUUID();
    expect(await propose(ACTOR, 'test_read', { key })).toMatchObject({ kind: 'auto' });
    await junkRuns(app, JUNK, { state: 'proposed', actor: ACTOR, tool: 'test_write' });
    await junk(ACTOR, 'escalated', JUNK);
    await junk(ACTOR, 'idempotency_mismatch', JUNK);

    const refused = async () => {
      plans.length = 0;
      expect(await propose(ACTOR, 'test_write', { payload: { x: 1 } })).toEqual({ kind: 'rate_limited' });
      expect(await capRule(ACTOR, 'write', null)).toEqual({ escalationCap: 'block', grindCap: 'block' });
      return rowsRead();
    };
    // Without statistics PostgreSQL may collect the whole window before it applies the LIMIT.
    await noStatistics();
    for (const n of Object.values(await refused())) expect(n).toBeLessThanOrEqual(JUNK + 1);
    // With them, each count stops at the number that decides.
    await admin.query('ANALYZE action_runs, audit_events');
    expect(await refused()).toEqual({ preCheck: PRE_CHECK_CAP + 1, escalated: ESCALATION_CAP, grind: GRIND_CAP + 1 });

    const { rows } = await admin.query<{ now: Date }>('SELECT clock_timestamp() AS now');
    const after = (ms: number) => new Date(rows[0]!.now.getTime() + ms + 1);
    plans.length = 0;
    expect(await capRule(ACTOR, 'write', after(ESCALATION_WINDOW_MS))).toEqual({ escalationCap: 'allow', grindCap: 'block' });
    expect(rowsRead()).toEqual({ escalated: 0, grind: GRIND_CAP + 1 });
    plans.length = 0;
    expect(await capRule(ACTOR, 'write', after(GRIND_WINDOW_MS))).toEqual({ escalationCap: 'allow', grindCap: 'allow' });
    expect(rowsRead()).toEqual({ escalated: 0, grind: 0 });
    plans.length = 0;
    expect(await propose(ACTOR, 'test_read', { key, payload: { q: 2 }, now: after(PRE_CHECK_WINDOW_MS) })).toEqual({ kind: 'idempotent_mismatch' });
    expect(rowsRead()).toEqual({ preCheck: 0, mismatch: 0 });
  });
});

// ── The edge of each window ───────────────────────────────────────────────────

/**
 * One row at the edge decides: the others, one too few for the limit, are well inside.
 * The injected clock makes the edge exact. ('>' leaves out a row exactly at the edge, '>=' counts it.)
 */
describe.each([
  ['1 µs inside the window', 1, { strict: true, inclusive: true }],
  ['exactly at its start', 0, { strict: false, inclusive: true }],
  ['1 µs before it', -1, { strict: false, inclusive: false }],
])('the edge of each window: a row %s', (_where, micros, counted) => {
  let now: Date;
  let actor: string;
  beforeEach(async () => {
    now = (await admin.query<{ now: Date }>(`SELECT date_trunc('milliseconds', clock_timestamp()) AS now`)).rows[0]!.now;
    actor = `limits-edge-${randomUUID()}`;
  });

  const AT = (now$: string, ms$: string, us$: string) => `${now$}::timestamptz - ${ms$}::int * interval '1 millisecond' + ${us$}::int * interval '1 microsecond'`;
  const runs = (actionClass: string, n: number, windowMs: number, us: number) => runsAt(actor, actionClass, n, AT('$4', '$5', '$6'), [now, windowMs, us]);
  const INSIDE = 30_000_000; // 30 s, in µs
  /** Appended as the login does, then dated to the microsecond by the owner. */
  const events = async (type: string, n: number, windowMs: number, us: number) => {
    const { rows } = await admin.query<{ head: string }>('SELECT max(seq_no) AS head FROM audit_events');
    await junk(actor, type, n);
    await adminSeed(admin, `UPDATE audit_events SET created_at = ${AT('$2', '$3', '$4')} WHERE seq_no > $1`, [rows[0]!.head, now, windowMs, us]);
  };

  it('escalation cap (after the start)', async () => {
    await events('escalated', ESCALATION_CAP - 1, ESCALATION_WINDOW_MS, INSIDE);
    await events('escalated', 1, ESCALATION_WINDOW_MS, micros);
    expect((await capRule(actor, 'read', now))['escalationCap']).toBe(counted.strict ? 'block' : 'allow');
  });

  it('grind cap (after the start); reads never count', async () => {
    await runs('read', GRIND_CAP + 10, GRIND_WINDOW_MS, INSIDE);
    await runs('write', GRIND_CAP - 1, GRIND_WINDOW_MS, INSIDE);
    await runs('destructive', 1, GRIND_WINDOW_MS, INSIDE);
    await runs('write', 1, GRIND_WINDOW_MS, micros);
    expect((await capRule(actor, 'write', now))['grindCap']).toBe(counted.strict ? 'block' : 'allow');
    expect((await capRule(actor, 'read', now))['grindCap']).toBe('allow');
  });

  it('flood guard (from the start)', async () => {
    await runs('read', PRE_CHECK_CAP, PRE_CHECK_WINDOW_MS, INSIDE);
    await runs('read', 1, PRE_CHECK_WINDOW_MS, micros);
    expect((await propose(actor, 'test_read', { now })).kind).toBe(counted.inclusive ? 'rate_limited' : 'auto');
  });

  it('mismatch cap (from the start)', async () => {
    const key = randomUUID();
    expect((await propose(actor, 'test_read', { key, now })).kind).toBe('auto');
    await events('idempotency_mismatch', MISMATCH_CAP - 1, MISMATCH_WINDOW_MS, INSIDE);
    await events('idempotency_mismatch', 1, MISMATCH_WINDOW_MS, micros);
    expect((await propose(actor, 'test_read', { key, payload: { q: 2 }, now })).kind).toBe(counted.inclusive ? 'idempotent_mismatch_capped' : 'idempotent_mismatch');
  });

  it('one idempotency_mismatch_capped event per window (from the start)', async () => {
    const key = randomUUID();
    expect((await propose(actor, 'test_read', { key, now })).kind).toBe('auto');
    await events('idempotency_mismatch', MISMATCH_CAP, MISMATCH_WINDOW_MS, INSIDE);
    await events('idempotency_mismatch_capped', 1, MISMATCH_WINDOW_MS, micros);
    expect((await propose(actor, 'test_read', { key, payload: { q: 2 }, now })).kind).toBe('idempotent_mismatch_capped');
    const { rows } = await admin.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE actor_id = $1 AND event_type = 'idempotency_mismatch_capped'`, [actor]);
    expect(rows[0]!.n).toBe(counted.inclusive ? 1 : 2);
  });
});
