import type { Pool, PoolClient } from 'pg';
import { createSweeper, sweepExpiredApprovals, sweepStaleExecuting, type SweeperConfig } from '../src/sweeper';
import type { RepoConfig } from '../src/state-machine/repository';
import { makeKeyRing } from '../src/config';
import { PoolTimeoutError } from '../src/db/pool';
import { clearLogs, logs } from './helpers/logCapture';
import { countUnhandled } from './helpers/unhandled';

jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));

const LOOP_CFG: SweeperConfig & RepoConfig = {
  sweeperIntervalMs: 1000,
  sweeperBatchSize: 1,
  executingStaleSeconds: 60,
  auditHmacKeys: makeKeyRing('loop-test-audit-key-32-chars!!!!!'),
  retentionDays: 30,
};

/** withClient listens for client errors during a checkout. */
const LISTENERS = { on() { return this; }, removeListener() { return this; } } as unknown as Pick<PoolClient, 'on' | 'removeListener'>;

function fakeQueryResult(rows: Record<string, unknown>[] = []) {
  return { rows, rowCount: rows.length, command: 'SELECT', oid: 0, fields: [] };
}

interface InstrumentedPool {
  pool: Pool;
  connectCount(): number;
}

function makeInstrumentedPool(opts: { failConnect?: boolean } = {}): InstrumentedPool {
  let count = 0;
  const pool = {
    connect: () => {
      count++;
      if (opts.failConnect) return Promise.reject(new Error('simulated DB failure'));
      const client: Partial<PoolClient> = {
        query: () => Promise.resolve(fakeQueryResult()),
        release: () => {},
        ...LISTENERS,
      };
      return Promise.resolve(client as PoolClient);
    },
    query: () => Promise.resolve(fakeQueryResult([{ cnt: '0' }])),
    end: () => Promise.resolve(),
  } as unknown as Pool;
  return { pool, connectCount: () => count };
}

afterEach(() => {
  // In this order: undoing a spy on a fake setTimeout puts the fake one back.
  jest.restoreAllMocks();
  jest.useRealTimers();
});

// ---------------------------------------------------------------------------
// (a) runOnce failure does not reject; next cycle still runs
// ---------------------------------------------------------------------------

test('runOnce failure does not cause stop() to reject', async () => {
  jest.useFakeTimers();
  const { pool } = makeInstrumentedPool({ failConnect: true });
  const sweeper = createSweeper(pool, LOOP_CFG);

  sweeper.start();
  await jest.advanceTimersByTimeAsync(LOOP_CFG.sweeperIntervalMs);
  await expect(sweeper.stop()).resolves.toBeUndefined();
});

test('after a failed cycle the next cycle is still scheduled', async () => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);

  const { pool, connectCount } = makeInstrumentedPool({ failConnect: true });
  const sweeper = createSweeper(pool, LOOP_CFG);

  sweeper.start();
  // Fire cycle 1 (jitter = 0)
  await jest.advanceTimersByTimeAsync(10);
  const afterCycle1 = connectCount();
  expect(afterCycle1).toBeGreaterThanOrEqual(1);

  // After failure, currentDelay = 2000ms. Advance 2000ms to trigger cycle 2.
  await jest.advanceTimersByTimeAsync(2010);
  expect(connectCount()).toBeGreaterThan(afterCycle1);

  await sweeper.stop();
});

// ---------------------------------------------------------------------------
// (b) Delay doubles on consecutive failures, capped at 60 s
// ---------------------------------------------------------------------------

test('delay doubles on consecutive failures and caps at 60 s', async () => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);

  const scheduledDelays: number[] = [];
  // Spy on setTimeout AFTER fake timers are installed so we wrap the fake.
  const realFakeSetTimeout = global.setTimeout;
  jest.spyOn(global, 'setTimeout').mockImplementation(
    (fn: Parameters<typeof setTimeout>[0], delay?: number) => {
      if (typeof delay === 'number') scheduledDelays.push(delay);
      return realFakeSetTimeout(fn as () => void, delay);
    },
  );

  const { pool } = makeInstrumentedPool({ failConnect: true });
  const sweeper = createSweeper(pool, { ...LOOP_CFG, sweeperIntervalMs: 1000 });

  sweeper.start();
  // [0] = jitter (0), cycle 1 fires immediately
  await jest.advanceTimersByTimeAsync(10);
  // [1] should be 2000 (doubled from 1000)
  expect(scheduledDelays.at(-1)).toBe(2000);

  await jest.advanceTimersByTimeAsync(2010);
  // [2] should be 4000
  expect(scheduledDelays.at(-1)).toBe(4000);

  // Advance through cycles 3-6 to reach the cap
  await jest.advanceTimersByTimeAsync(4010);   // cycle 3
  await jest.advanceTimersByTimeAsync(8010);   // cycle 4
  await jest.advanceTimersByTimeAsync(16010);  // cycle 5
  await jest.advanceTimersByTimeAsync(32010);  // cycle 6
  // After cycle 6: min(64000, 60000) = 60000
  expect(scheduledDelays.at(-1)).toBe(60000);

  await sweeper.stop();
});

test('delay resets to base interval after a successful cycle', async () => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);

  const scheduledDelays: number[] = [];
  const realFakeSetTimeout = global.setTimeout;
  jest.spyOn(global, 'setTimeout').mockImplementation(
    (fn: Parameters<typeof setTimeout>[0], delay?: number) => {
      if (typeof delay === 'number') scheduledDelays.push(delay);
      return realFakeSetTimeout(fn as () => void, delay);
    },
  );

  // Fail once, then succeed
  let callCount = 0;
  const pool = {
    connect: () => {
      callCount++;
      if (callCount <= 2) return Promise.reject(new Error('first cycle fails'));
      return Promise.resolve({
        query: () => Promise.resolve(fakeQueryResult()),
        release: () => {},
        ...LISTENERS,
      } as unknown as PoolClient);
    },
    query: () => Promise.resolve(fakeQueryResult([{ cnt: '0' }])),
    end: () => Promise.resolve(),
  } as unknown as Pool;

  const sweeper = createSweeper(pool, { ...LOOP_CFG, sweeperIntervalMs: 1000 });
  sweeper.start();

  await jest.advanceTimersByTimeAsync(10);
  // After failure: last scheduled delay should be 2000
  expect(scheduledDelays.at(-1)).toBe(2000);

  await jest.advanceTimersByTimeAsync(2010);
  // After success: last scheduled delay should reset to 1000
  expect(scheduledDelays.at(-1)).toBe(1000);

  await sweeper.stop();
});

// ---------------------------------------------------------------------------
// (b2) stop() waits for in-flight cycle (catches mutation: stop resolves immediately)
// ---------------------------------------------------------------------------

test('stop() waits for an in-flight cycle before resolving', async () => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);

  let resolveConnect!: (c: PoolClient) => void;
  const fakeClient: Partial<PoolClient> = {
    query: () => Promise.resolve(fakeQueryResult()),
    release: () => {},
    ...LISTENERS,
  };
  const pool = {
    connect: () => new Promise<PoolClient>(res => { resolveConnect = res; }),
    query: () => Promise.resolve(fakeQueryResult([{ cnt: '0' }])),
    end: () => Promise.resolve(),
  } as unknown as Pool;

  const sweeper = createSweeper(pool, LOOP_CFG);
  sweeper.start();

  // Fire the initial timer synchronously (jitter=0) to start cycle 1.
  // runAllTimers() fires timers without awaiting their async chains, so the
  // cycle starts but blocks at pool.connect (which is a pending promise).
  jest.runAllTimers();

  let stopResolved = false;
  sweeper.stop().then(() => { stopResolved = true; }).catch(() => {});

  // stop() with correct code returns inFlight (still pending) → not resolved yet.
  // stop() with mutation returns Promise.resolve() → resolved on next microtask.
  await Promise.resolve();
  expect(stopResolved).toBe(false);

  // Let pool.connect resolve so cycle 1 can complete.
  resolveConnect(fakeClient as PoolClient);
  for (let i = 0; i < 50; i++) await Promise.resolve();

  expect(stopResolved).toBe(true);
});

// ---------------------------------------------------------------------------
// (c) start() then stop() before first timer fires = 0 cycles
// ---------------------------------------------------------------------------

test('stop() before first timer fires cancels all cycles', async () => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0.9); // large jitter to ensure timer hasn't fired

  const { pool, connectCount } = makeInstrumentedPool({ failConnect: true });
  const sweeper = createSweeper(pool, { ...LOOP_CFG, sweeperIntervalMs: 1000 });

  sweeper.start();
  // stop() BEFORE advancing timers — pending timer is cleared
  await sweeper.stop();

  // Even if we advance past the original jitter delay, no cycle should run
  await jest.advanceTimersByTimeAsync(LOOP_CFG.sweeperIntervalMs * 3);

  expect(connectCount()).toBe(0);
});

// ---------------------------------------------------------------------------
// (d) No unhandledRejection during a failed cycle
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// (8c) isStopping() check inside sweep loop prevents new iterations
// ---------------------------------------------------------------------------

test('sweepExpiredApprovals: isStopping() mid-loop breaks immediately', async () => {
  // Pool returns one row on first call, but isStopping becomes true after first
  let callCount = 0;
  let stopping = false;

  const fakeClient: Partial<PoolClient> = {
    query: (q: unknown) => {
      const sql = typeof q === 'string' ? q : (q as { text?: string }).text ?? '';
      if (sql.includes('ROLLBACK')) return Promise.resolve(fakeQueryResult());
      // SELECT returns one row first time, then stopping is set
      return Promise.resolve(fakeQueryResult(sql.includes('SKIP LOCKED') ? [{ id: 'run-1' }] : []));
    },
    release: () => {},
    ...LISTENERS,
  };

  const pool = {
    connect: () => {
      callCount++;
      stopping = true; // Set stopping after first connect so the loop breaks
      return Promise.resolve(fakeClient as PoolClient);
    },
    query: () => Promise.resolve(fakeQueryResult([{ cnt: '0' }])),
    end: () => Promise.resolve(),
  } as unknown as Pool;

  const result = await sweepExpiredApprovals(pool, LOOP_CFG, () => stopping);
  // Loop breaks after 1 iteration because isStopping() returns true at start of iteration 2
  expect(callCount).toBe(1);
  void result;
});

// ---------------------------------------------------------------------------
// (9) isUnavailableError stops the loop and is reported to the cycle
//     (rethrown, so the cycle counts an error and backs off), with no per-row error log
// ---------------------------------------------------------------------------

test('sweepExpiredApprovals: isUnavailableError stops the loop and is rethrown, without a per-row error log', async () => {
  const unavailErr = new PoolTimeoutError(new Error('simulated timeout'));

  let connectCallCount = 0;
  const pool = {
    connect: () => {
      connectCallCount++;
      return Promise.reject(unavailErr);
    },
    query: () => Promise.resolve(fakeQueryResult([{ cnt: '0' }])),
    end: () => Promise.resolve(),
  } as unknown as Pool;

  clearLogs();
  await expect(sweepExpiredApprovals(pool, { ...LOOP_CFG, sweeperBatchSize: 10 })).rejects.toBe(unavailErr);

  // Stops on the first unavailable error — only 1 connect attempt
  expect(connectCallCount).toBe(1);
  expect(logs().filter(l => Number(l['level']) >= 50)).toHaveLength(0);
});

test('sweepStaleExecuting: isUnavailableError stops the loop and is rethrown', async () => {
  const unavailErr = new PoolTimeoutError(new Error('simulated timeout'));

  let connectCallCount = 0;
  const pool = {
    connect: () => {
      connectCallCount++;
      return Promise.reject(unavailErr);
    },
    query: () => Promise.resolve(fakeQueryResult([{ cnt: '0' }])),
    end: () => Promise.resolve(),
  } as unknown as Pool;

  await expect(sweepStaleExecuting(pool, { ...LOOP_CFG, sweeperBatchSize: 10 })).rejects.toBe(unavailErr);
  expect(connectCallCount).toBe(1);
});

test('database unavailable: the cycle stops at the first step, logs one warning, and backs off', async () => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);
  const scheduledDelays: number[] = [];
  const realFakeSetTimeout = global.setTimeout;
  jest.spyOn(global, 'setTimeout').mockImplementation(
    (fn: Parameters<typeof setTimeout>[0], delay?: number) => {
      if (typeof delay === 'number') scheduledDelays.push(delay);
      return realFakeSetTimeout(fn as () => void, delay);
    },
  );
  clearLogs();

  let connects = 0;
  let queries = 0;
  const pool = {
    connect: () => { connects++; return Promise.reject(Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })); },
    query: () => { queries++; return Promise.reject(Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })); },
    end: () => Promise.resolve(),
  } as unknown as Pool;

  const sweeper = createSweeper(pool, { ...LOOP_CFG, sweeperIntervalMs: 1000 });
  sweeper.start();
  await jest.advanceTimersByTimeAsync(10);
  await sweeper.stop();
  jest.restoreAllMocks();

  expect(connects).toBe(1); // the first step only
  expect(queries).toBe(0);  // later steps (receipts, purges) skipped
  expect(scheduledDelays.at(-1)).toBe(2000);
  const warns = logs().filter(l => l['msg'] === 'sweeper step failed: database unavailable; skipping the rest of this cycle');
  expect(warns).toEqual([expect.objectContaining({ level: 40, step: 'sweepExpiredApprovals' })]);
  expect(logs().filter(l => Number(l['level']) >= 50)).toHaveLength(0);
});

test('failed cycle emits no unhandledRejection', () => countUnhandled(async unhandled => {
  jest.useFakeTimers();
  jest.spyOn(Math, 'random').mockReturnValue(0);

  const { pool, connectCount } = makeInstrumentedPool({ failConnect: true });
  const sweeper = createSweeper(pool, LOOP_CFG);

  sweeper.start();
  await jest.advanceTimersByTimeAsync(10);
  expect(connectCount()).toBeGreaterThanOrEqual(1); // the cycle ran, and failed
  await sweeper.stop();

  // Node reports them once the event loop has turned.
  jest.useRealTimers();
  await new Promise(r => setTimeout(r, 50));
  expect(unhandled()).toBe(0);
}));
