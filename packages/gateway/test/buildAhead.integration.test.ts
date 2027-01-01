/**
 * The run index's build reads one batch ahead (src/runIndex/index.ts, scan): while the runs
 * of one batch are checked, the next batch's rows, and where their events are, are read.
 * Each test holds or fails single queries of a build, to show what that must not change:
 * one batch ahead at most, no event and none of the byte budget early, nothing left running
 * or unhandled when the index stops, fails or is rebuilt, and no genuine run skipped.
 */
import nativeModule from 'node:module';
import { Pool, type PoolConfig } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { hookedPool, type HookedPool } from './helpers/hookedPool';
import { loadConfig, type GatewayConfig } from '../src/config';
import { logger } from '../src/logger';
import { byteBudget_TEST_ONLY } from '../src/db/byteBudget';
import { chainedEventFromRow } from '../src/audit/chain';
import type { EventRow } from '../src/audit/proof';
import { ProposalVerdicts } from '../src/audit/proposals';
import { applyEventTx } from '../src/state-machine/repository';
import type { RepositoryEvent } from '../src/state-machine/machine';
import { RunIndex, WORKING_STATES } from '../src/runIndex';
import { setLocalEventSink } from '../src/runIndex/localEvents';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'ahead-app-pw-not-a-secret';
const AGENT = 'ahead-agent';
const APPROVER = 'ahead-approver';
/** Full batches of pending runs, BATCH runs each. */
const BATCHES = 4;
const BATCH = 2;

let admin: Pool;
let config: GatewayConfig;
let errors: jest.SpyInstance;
const runs = new Map<string, SeededRun>();
const started: Array<{ idx: RunIndex; pool: Pool }> = [];

const isScan = (sql: string) => /FROM action_runs\s+WHERE current_state = \$2 AND id > \$1::uuid/.test(sql);
const isLocate = (sql: string) => sql.includes('CROSS JOIN LATERAL (SELECT seq_no, byte_size FROM public.audit_events');
const isLoad = (sql: string) => sql.endsWith('FROM public.audit_events WHERE seq_no = ANY($1::bigint[])');
const count = (h: HookedPool, is: (sql: string) => boolean) => h.sent.filter(is).length;

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));
async function until(cond: () => boolean, ms = 30_000): Promise<void> {
  for (const end = Date.now() + ms; !cond();) {
    if (Date.now() > end) throw new Error('timed out');
    await sleep(5);
  }
}
/** Until no query has been sent for a while. */
async function quiet(h: HookedPool): Promise<void> {
  for (let n = -1; n !== h.sent.length;) { n = h.sent.length; await sleep(150); }
}

const gates: Array<{ open: () => void }> = [];
/** Holds queries until they are let through, one at a time or (open) all from now on. Opened after the test at the latest. */
function gate() {
  const held: Array<() => void> = [];
  let isOpen = false;
  const g = {
    hold: (): Promise<void> => (isOpen ? Promise.resolve() : new Promise(r => { held.push(r); })),
    held: () => held.length,
    letOne: () => held.shift()?.(),
    open: () => { isOpen = true; for (const r of held.splice(0)) r(); },
  };
  gates.push(g);
  return g;
}

/**
 * Counts what Node reports as unhandled rejections (in the gateway they end the process).
 * Jest gives tests a copy of `process` whose listeners never hear of them, so this listens
 * on the real one.
 */
async function countUnhandled(fn: (reported: () => number) => Promise<void>): Promise<void> {
  const real = (nativeModule as unknown as { _load(name: string): NodeJS.Process })._load('node:process');
  let n = 0;
  const count = () => { n++; };
  real.on('unhandledRejection', count);
  try {
    // It does hear of one: a rejection handled only a moment later.
    const late = Promise.reject(new Error('handled late'));
    await sleep(50);
    late.catch(() => undefined);
    expect(n).toBe(1);
    n = 0;
    await fn(() => n);
  } finally { real.removeListener('unhandledRejection', count); }
}

function appConfig(): PoolConfig {
  const u = new URL(DB_URL);
  return { connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 6 };
}

/** An index on a hooked pool, as in a gateway that has just started: nothing known yet, and no timed pass during the test. */
function indexOn(h: HookedPool, scanBatch = BATCH): RunIndex {
  const idx = new RunIndex(h.pool, {
    keys: config.auditHmacKeys, warnEntries: 100_000, scanBatch, verdicts: new ProposalVerdicts(),
    refreshMs: 3_600_000, followIntervalMs: 3_600_000, reconcileIntervalMs: 3_600_000,
  });
  started.push({ idx, pool: h.pool });
  return idx;
}
const ready = (idx: RunIndex) => until(() => idx.indexState === 'ready');

/** The genuine runs in a working state now, by id: [id, state]. */
async function working(): Promise<Array<[string, string]>> {
  const { rows } = await admin.query<{ id: string; s: string }>(
    'SELECT id, current_state AS s FROM action_runs WHERE actor_id = $1 AND current_state = ANY($2) ORDER BY id', [AGENT, WORKING_STATES]);
  return rows.map(r => [r.id, r.s]);
}
const entries = (idx: RunIndex): Array<[string, string]> => idx.store.ids().sort().map(id => [id, idx.store.hint(id)!.state]);

async function seed(state: Parameters<typeof seedRun>[2]['state']): Promise<SeededRun> {
  const r = await seedRun(admin, config, { state, actorId: AGENT, approvedBy: APPROVER, ttlSeconds: 86_400, viaApproval: true });
  runs.set(r.id, r);
  return r;
}
async function apply(id: string, ev: RepositoryEvent): Promise<void> {
  const c = await admin.connect();
  try {
    await c.query('BEGIN');
    expect((await applyEventTx(c, id, ev, config)).ok).toBe(true);
    await c.query('COMMIT');
  } finally { c.release(); }
}
const approve = (id: string) => apply(id, { type: 'approve', approverId: APPROVER, payloadHash: runs.get(id)!.hash });
/** What another gateway instance does: this one's index isn't told. */
async function elsewhere<T>(idx: RunIndex, fn: () => Promise<T>): Promise<T> {
  setLocalEventSink(null);
  try { return await fn(); } finally { setLocalEventSink(events => idx.noteLocal(events)); }
}

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: AGENT, AGENT_TOKEN: 'ahead-agent-token-that-is-32-chars!',
    APPROVER_ID: APPROVER, APPROVER_TOKEN: 'ahead-approver-token-that-is-32-ch!', AUDIT_HMAC_KEYS: 'k1:ahead-audit-key-that-is-32-chars!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'8'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'ahead-redaction-key-that-32-chars!', EXECUTOR_ENABLED: 'false',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  for (let i = 0; i < BATCHES * BATCH; i++) await seed('pending_approval');
});
beforeEach(() => { errors = jest.spyOn(logger, 'error').mockImplementation(() => undefined); });
afterEach(async () => {
  for (const g of gates.splice(0)) g.open();
  for (const { idx, pool } of started.splice(0)) { await idx.stop(); await pool.end(); }
  setLocalEventSink(null);
  errors.mockRestore();
});
afterAll(async () => { await admin.end(); });
const buildErrors = () => errors.mock.calls.filter(c => (c[0] as { step?: string }).step === 'run_index_build')
  .map(c => (c[0] as { err: Error }).err.message);

describe('what is read ahead', () => {
  it('one batch, never two, and no event before its batch is checked', async () => {
    const loads = gate();
    const h = hookedPool(appConfig(), sql => (isLoad(sql) ? loads.hold() : undefined));
    const idx = indexOn(h);
    idx.start();
    for (let n = 1; n <= BATCHES; n++) {
      await until(() => loads.held() === 1);
      await quiet(h);
      // Batch n is being checked and batch n + 1 has been read, nothing after it. (One scan
      // more: the first state, proposed, has no rows. After the last full batch: an empty one.)
      expect({ n, scans: count(h, isScan), locates: count(h, isLocate), loads: count(h, isLoad), held: loads.held() })
        .toEqual({ n, scans: 1 + n + 1, locates: Math.min(n + 1, BATCHES), loads: n - 1, held: 1 });
      loads.letOne();
    }
    await ready(idx);
    expect(entries(idx)).toEqual(await working());
  });

  it('without the byte budget: a batch waiting for it does not keep the next one from being read', async () => {
    const { bytes } = byteBudget_TEST_ONLY;
    const release = await bytes.acquire(bytes.capacity, true); // another load holds all of it
    const h = hookedPool(appConfig(), () => undefined);
    const idx = indexOn(h);
    try {
      idx.start();
      await until(() => bytes.waiting === 1);
      await quiet(h);
      expect({ waiting: bytes.waiting, scans: count(h, isScan), locates: count(h, isLocate), loads: count(h, isLoad) })
        .toEqual({ waiting: 1, scans: 3, locates: 2, loads: 0 });
    } finally { release(); }
    await ready(idx);
    expect(entries(idx)).toEqual(await working());
  });
});

describe('a batch being read ahead when the scan ends early', () => {
  /** The third row scan: the one read ahead while the first batch with rows is checked. */
  const AHEAD = 3;

  it('stop() waits for it: afterwards the index sends no query', async () => {
    const ahead = gate();
    let scans = 0;
    const h = hookedPool(appConfig(), sql => (isScan(sql) && ++scans === AHEAD ? ahead.hold() : undefined));
    const idx = indexOn(h);
    idx.start();
    await until(() => ahead.held() === 1 && count(h, isLoad) === 1);
    let stopped = false;
    const stopping = idx.stop().then(() => { stopped = true; });
    await sleep(300); // the check has ended by now
    expect({ stopped, inFlight: h.inFlight() }).toEqual({ stopped: false, inFlight: 1 });
    ahead.open();
    await stopping;
    expect(h.inFlight()).toBe(0);
    const sent = h.sent.length;
    await sleep(300);
    expect(h.sent.slice(sent)).toEqual([]);
    expect(idx.indexState).toBe('building');
  });

  it('it fails while the batch before it is checked: no unhandled rejection, the build is tried again and finds every run', () =>
    countUnhandled(async reported => {
      const loads = gate();
      let scans = 0;
      const h = hookedPool(appConfig(), sql => {
        if (isScan(sql) && ++scans === AHEAD) throw new Error('the read ahead failed');
        return isLoad(sql) ? loads.hold() : undefined;
      });
      const idx = indexOn(h);
      idx.start();
      await until(() => scans === AHEAD && loads.held() === 1);
      await sleep(300);
      // Node would have reported it by now. The failure is thrown where the batch is awaited: after the check.
      expect({ unhandled: reported(), errors: buildErrors() }).toEqual({ unhandled: 0, errors: [] });
      loads.open();
      await until(() => buildErrors().length > 0);
      expect(idx.indexState).toBe('building');
      await ready(idx);
      expect({ unhandled: reported(), errors: buildErrors() }).toEqual({ unhandled: 0, errors: ['the read ahead failed'] });
      expect(entries(idx)).toEqual(await working());
    }));

  it('the check fails while it is read: the scan ends only after it, then the build is tried again and finds every run', async () => {
    const ahead = gate();
    let scans = 0;
    let failed = false;
    const h = hookedPool(appConfig(), sql => {
      if (isScan(sql) && ++scans === AHEAD) return ahead.hold();
      if (isLoad(sql) && !failed) { failed = true; throw new Error('the check failed'); }
      return undefined;
    });
    const idx = indexOn(h);
    idx.start();
    await until(() => failed && ahead.held() === 1);
    await sleep(300);
    expect(buildErrors()).toEqual([]);
    ahead.open();
    await until(() => buildErrors().length > 0);
    expect(h.inFlight()).toBe(0);
    await ready(idx);
    expect(buildErrors()).toEqual(['the check failed']);
    expect(entries(idx)).toEqual(await working());
  });

  it('a rebuild starts only after the scan it replaces has ended, with what that was reading; the replaced one never counts as built', async () => {
    const ahead = gate();
    let scans = -Infinity;
    const h = hookedPool(appConfig(), sql => (isScan(sql) && ++scans === AHEAD ? ahead.hold() : undefined));
    const idx = indexOn(h);
    idx.start();
    await ready(idx);
    await idx.catchUp(1000);
    // As the follower does when it finds the database restored to an earlier point.
    const rebuild = () => { (idx as unknown as { startRebuild(): void }).startRebuild(); };
    const info = jest.spyOn(logger, 'info');
    try {
      scans = 0;
      rebuild();
      await until(() => ahead.held() === 1);
      await quiet(h);
      const before = count(h, isScan);
      rebuild();
      await quiet(h);
      expect({ sent: count(h, isScan) - before, inFlight: h.inFlight(), state: idx.indexState }).toEqual({ sent: 0, inFlight: 1, state: 'rebuilding' });
      ahead.open();
      await ready(idx);
      await quiet(h);
      // The first rebuild ended there (its third scan); the second one read everything: the empty state,
      // the full batches, the empty one after them, and the three states after pending_approval.
      expect(count(h, isScan) - before).toBe(1 + 1 + BATCHES + 1 + 3);
      expect(info.mock.calls.filter(c => (c[0] as { step?: string }).step === 'run_index_built')).toHaveLength(1);
      expect(entries(idx)).toEqual(await working());
    } finally { info.mockRestore(); }
  });
});

describe('no genuine run is skipped', () => {
  it('runs that change after their batch was read and before it is checked, and new ones', async () => {
    const pending = (await working()).filter(([, s]) => s === 'pending_approval').map(([id]) => id);
    expect(pending).toHaveLength(BATCHES * BATCH);
    const [, checking, known, finishing] = pending as [string, string, string, string]; // batch 1: 0 and 1, batch 2: 2 and 3
    const loads = gate();
    const first = gate();
    let scans = 0;
    const h = hookedPool(appConfig(), sql => (isLoad(sql) ? loads.hold() : isScan(sql) && ++scans === 1 ? first.hold() : undefined));
    const idx = indexOn(h);
    idx.start();
    await until(() => first.held() === 1);
    // One run is an entry already, from this instance's own event.
    const { rows: [ev] } = await admin.query<EventRow>('SELECT * FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no LIMIT 1', [known]);
    idx.noteLocal([chainedEventFromRow(ev!)]);
    await idx.freshen();
    expect(idx.store.hint(known)?.state).toBe('pending_approval');
    first.open();
    await until(() => loads.held() === 1 && scans === 3);
    await quiet(h);
    // Batch 1 is being checked and batch 2 has been read, every run in both as pending.
    await approve(known);                                          // this instance: its entry changes
    await apply(finishing, { type: 'reject', approverId: APPROVER }); // this instance: not an entry yet
    await idx.freshen();
    await elsewhere(idx, () => approve(checking));
    const added = await elsewhere(idx, () => seed('pending_approval'));
    expect(idx.store.hint(known)?.state).toBe('approved');
    loads.letOne();
    await until(() => loads.held() === 1);
    loads.letOne();
    await until(() => loads.held() === 1);
    // Batch 2 has been added: the row read before the approval didn't put the entry back to pending.
    expect(idx.store.hint(known)?.state).toBe('approved');
    loads.open();
    await ready(idx);
    expect(await idx.catchUp(60_000)).toBe(true);
    const now = await working();
    expect(entries(idx)).toEqual(now);
    expect(now).toEqual(expect.arrayContaining([[known, 'approved'], [checking, 'approved'], [added.id, 'pending_approval']]));
    expect(now.map(([id]) => id)).not.toContain(finishing);
  });

  describe('whatever the batch size, among junk', () => {
    beforeAll(async () => {
      for (const [state, n] of [['proposed', 3], ['approved', 4], ['executing', 1], ['outcome_unknown', 2]] as const) for (let i = 0; i < n; i++) await seed(state);
      const app = new Pool(appConfig());
      try {
        // Half of the junk has a junk proposal, the other half none.
        for (const state of ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown'] as const) {
          const junk = await junkRuns(app, 8, { state });
          await junkEvents(app, junk.slice(0, 4).map(j => junkProposal(j)));
        }
      } finally { await app.end(); }
    });

    it.each([1, 2, 3, 4, 5, 7, 1000])('batches of %i: every working row is read once, exactly the genuine runs are entries', async scanBatch => {
      const h = hookedPool(appConfig(), () => undefined);
      const idx = indexOn(h, scanBatch);
      idx.start();
      await ready(idx);
      const genuine = await working();
      expect(entries(idx)).toEqual(genuine);
      const { rows: [n] } = await admin.query<{ rows: number }>('SELECT count(*)::int AS rows FROM action_runs WHERE current_state = ANY($1)', [WORKING_STATES]);
      expect(idx.lastBuild).toMatchObject({ rows_read: n!.rows, runs_checked: n!.rows, genuine_added: genuine.length });
    });
  });
});
