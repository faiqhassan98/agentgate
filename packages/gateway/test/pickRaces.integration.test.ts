/**
 * The executor's claim and the sweeper's three picks are given run ids found earlier (the
 * run index's hints, or the walk). Everything that makes a run eligible is checked again on
 * the row by the statement that locks it, so a run that changed in between is left alone:
 *  - before: it changed after the ids were picked, before the statement began;
 *  - during: it changed after the statement took its snapshot, before it locked the row.
 *    PostgreSQL then checks the WHERE clause again on the row's new version. The test holds
 *    the real statement at that point with an advisory lock added to its WHERE clause.
 * Each case changes one column only (triggers off), so it shows that very condition is
 * checked, and looks at what the locking statement returned: later steps would refuse most
 * of these runs too.
 */
import { join } from 'node:path';
import { Client, Pool, type PoolConfig } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { loadConfig, type GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import type { RunIndex } from '../src/runIndex';
import { claimAndRun, type ExecutorConfig } from '../src/executor/worker';
import { sweepExpiredApprovals, sweepNeverClaimed, sweepStaleExecuting } from '../src/sweeper';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
const GATE = 7_340_021;
const PICK = /FOR UPDATE (OF ar )?SKIP LOCKED/;
const STALE_SECONDS = 3600;

let admin: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

/** What each locking statement returned, in order; and whether the first one waits for the gate. */
let picks: number[] = [];
let gated = false;
class PickClient extends Client {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  override query(...args: any[]): any {
    const real = super.query.bind(this) as unknown as (...a: unknown[]) => unknown;
    const [text, params] = args as [unknown, unknown];
    if (typeof text !== 'string' || !PICK.test(text)) return real(...args);
    const sql = gated ? text.replace('WHERE ', `WHERE (SELECT pg_advisory_xact_lock_shared(${GATE})::text) IS NOT NULL AND `) : text;
    gated = false;
    return (real(sql, params) as Promise<{ rowCount: number | null }>).then(res => { picks.push(res.rowCount ?? 0); return res; });
  }
}
let pool: Pool;

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'pick-agent', AGENT_TOKEN: 'pick-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'pick-approver', APPROVER_TOKEN: 'pick-approver-token-that-is-32-chars', AUDIT_HMAC_KEYS: 'k1:pick-audit-key-that-is-32-chars!!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'6'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'pick-redaction-key-that-32-chars!!', EXECUTOR_ENABLED: 'false',
  });
  try { config = { ...loadConfig(), executingStaleSeconds: STALE_SECONDS }; } finally { process.env = saved; }
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  pool = new Pool({ connectionString: DB_URL, max: 4, Client: PickClient } as PoolConfig);
});
beforeEach(async () => { picks = []; gated = false; await admin.query('DELETE FROM circuit_breaker'); });
afterAll(async () => { await pool.end(); await admin.end(); });

const connector = { call: jest.fn(async () => ({ ok: true as const, data: {} })) };
beforeEach(() => { connector.call.mockClear(); });

type Eligibility = 'approved' | 'unclaimed' | 'expired TTL' | 'stale unclaimed' | 'stale claimed';

/** A genuine run the path would take now. */
async function eligible(kind: Eligibility): Promise<SeededRun> {
  const run = await seedRun(admin, config, {
    state: kind === 'approved' ? 'approved' : kind === 'expired TTL' ? 'pending_approval' : 'executing',
    toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: 'pick-agent', approvedBy: 'pick-approver', payload: { n: Math.random() },
  });
  if (kind === 'expired TTL') await set(run, `ttl_expires_at = clock_timestamp() - interval '1 minute'`);
  if (kind.startsWith('stale')) {
    await set(run, `updated_at = clock_timestamp() - interval '2 hours'${kind === 'stale claimed' ? `, execution_claimed_at = clock_timestamp() - interval '2 hours'` : ''}`);
  }
  return run;
}
const set = (run: SeededRun, sql: string) => adminSeed(admin, `UPDATE action_runs SET ${sql} WHERE id = $1`, [run.id]);

const execConfig = (): ExecutorConfig => ({
  payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
  retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
  resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
  approverId: config.approverId, executionWindowSecs: config.executionWindowSecs,
});
/** A run index whose hints name this run, whatever its row says now. */
const hinting = (id: string) => ({ firstBuild: false, freshen: async () => undefined, sweepCandidates: async () => [id] }) as unknown as RunIndex;
const sweep = (fn: typeof sweepExpiredApprovals) => async (run: SeededRun) => (await fn(pool, { ...config, runIndex: hinting(run.id) })) > 0;
const claim = (list: 'approved' | 'executing', failedIds: string[] = []) => (run: SeededRun) =>
  claimAndRun(pool, execConfig(), catalog, connector, failedIds, undefined, undefined, { approved: [], executing: [], [list]: [run.id] });

const CLAIMED = `execution_claimed_at = clock_timestamp()`;
const PATHS: Array<{ name: string; kind: Eligibility; act: (run: SeededRun) => Promise<boolean>; ends: string; changes: Array<[string, string]> }> = [
  { name: 'executor: claiming an approved run', kind: 'approved', act: claim('approved'), ends: 'executed',
    changes: [['state', `current_state = 'executing'`]] },
  { name: 'executor: claiming an unclaimed executing run', kind: 'unclaimed', act: claim('executing'), ends: 'executed',
    changes: [['state', `current_state = 'outcome_unknown'`], ['claimed', CLAIMED]] },
  { name: 'sweeper: expiry', kind: 'expired TTL', act: sweep(sweepExpiredApprovals), ends: 'expired',
    changes: [['state', `current_state = 'approved', approved_by = 'pick-approver'`], ['TTL', `ttl_expires_at = clock_timestamp() + interval '1 hour'`]] },
  { name: 'sweeper: never claimed', kind: 'stale unclaimed', act: sweep(sweepNeverClaimed), ends: 'failed',
    changes: [['state', `current_state = 'outcome_unknown'`], ['claimed', CLAIMED], ['stale time', 'updated_at = clock_timestamp()']] },
  { name: 'sweeper: stale executing', kind: 'stale claimed', act: sweep(sweepStaleExecuting), ends: 'outcome_unknown',
    changes: [['state', `current_state = 'approved'`], ['unclaimed', 'execution_claimed_at = NULL'], ['stale time', 'updated_at = clock_timestamp()']] },
];

const rowOf = async (id: string) => (await admin.query('SELECT *, xmin::text FROM action_runs WHERE id = $1', [id])).rows[0] as Record<string, unknown>;
const eventsOf = async (id: string) => (await admin.query<{ n: number }>('SELECT count(*)::int AS n FROM audit_events WHERE action_run_id = $1', [id])).rows[0]!.n;

/** Runs `act` with its first locking statement held after its snapshot; `meanwhile` runs (and commits) before it goes on. */
async function heldAtTheLock(act: () => Promise<boolean>, meanwhile: () => Promise<unknown>): Promise<boolean> {
  const holder = await admin.connect();
  try {
    await holder.query('SELECT pg_advisory_lock($1)', [GATE]);
    gated = true;
    const acting = act();
    acting.catch(() => undefined);
    try {
      for (const end = Date.now() + 20_000; ;) {
        const { rows } = await admin.query(`SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND objid = $1 AND NOT granted`, [GATE]);
        if (rows.length > 0) break;
        if (Date.now() > end) throw new Error('the locking statement never reached the gate');
        await new Promise(r => setTimeout(r, 10));
      }
      await meanwhile();
    } finally { await holder.query('SELECT pg_advisory_unlock($1)', [GATE]); }
    return await acting;
  } finally { holder.release(); }
}

describe.each(PATHS)('$name', ({ kind, act, ends, changes }) => {
  it('unchanged: taken (also when held at the lock)', async () => {
    const a = await eligible(kind);
    expect(await act(a)).toBe(true);
    expect((await rowOf(a.id))['current_state']).toBe(ends);
    const b = await eligible(kind);
    expect(await heldAtTheLock(() => act(b), async () => undefined)).toBe(true);
    expect((await rowOf(b.id))['current_state']).toBe(ends);
  });

  it.each(changes.flatMap(([what, sql]) => [[what, 'before', sql], [what, 'during', sql]] as const))('%s changed %s the statement: left alone', async (_what, when, sql) => {
    const run = await eligible(kind);
    const events = await eventsOf(run.id);
    let changed: Record<string, unknown> | undefined;
    const change = async () => { await set(run, sql); changed = await rowOf(run.id); };
    if (when === 'before') await change();
    const took = when === 'before' ? await act(run) : await heldAtTheLock(() => act(run), change);
    expect(picks).toEqual([0]); // the locking statement itself returned nothing
    expect(took).toBe(false);
    expect(await rowOf(run.id)).toEqual(changed); // not even rewritten (xmin)
    expect(await eventsOf(run.id)).toBe(events);
    expect(connector.call).not.toHaveBeenCalled();
  });
});

it('the gate is after the snapshot: a plain read held there still sees the row as it was', async () => {
  const run = await eligible('approved');
  let seen: string | undefined;
  const reader = await admin.connect();
  try {
    await heldAtTheLock(async () => {
      gated = false;
      const { rows } = await reader.query<{ s: string }>(
        `SELECT current_state AS s FROM action_runs WHERE (SELECT pg_advisory_xact_lock_shared(${GATE})::text) IS NOT NULL AND id = $1`, [run.id]);
      seen = rows[0]!.s;
      return true;
    }, () => set(run, `current_state = 'executing'`));
  } finally { reader.release(); }
  expect(seen).toBe('approved');
  expect((await rowOf(run.id))['current_state']).toBe('executing');
});

describe.each([['approved', 'approved'], ['unclaimed', 'executing']] as const)('executor, %s run: the other conditions of the claim', (kind, list) => {
  it('the breaker tripped after the id was picked: not claimed', async () => {
    const run = await eligible(kind);
    await admin.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped, tripped_at, reset_at)
                       VALUES ('test_read', 5, true, clock_timestamp(), clock_timestamp() + interval '10 seconds')`);
    expect(await claim(list)(run)).toBe(false);
    expect(picks).toEqual([0]);
    expect(connector.call).not.toHaveBeenCalled();
  });

  it('a skipped id: not claimed', async () => {
    const run = await eligible(kind);
    expect(await claim(list, [run.id])(run)).toBe(false);
    expect(picks).toEqual([0]);
    expect(connector.call).not.toHaveBeenCalled();
  });
});
