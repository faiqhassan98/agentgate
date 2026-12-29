/**
 * Executor poll loop while the database is unavailable: it backs off (doubling,
 * capped at EXECUTOR_MAX_BACKOFF_MS), logs one line when the outage starts and
 * one when it ends, and goes back to the normal poll interval afterwards.
 */
import type { Pool, PoolClient } from 'pg';
import { createExecutor, EXECUTOR_MAX_BACKOFF_MS } from '../src/executor';
import { makeKeyRing } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { clearLogs, logs } from './helpers/logCapture';

jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));

const CFG = {
  payloadKeys: makeKeyRing(Buffer.alloc(32, 1)),
  auditHmacKeys: makeKeyRing('loop-test-audit-key-32-chars!!!!!'),
  redactionHmacKey: 'loop-test-redaction-key-32-chars!!',
  retentionDays: 30,
  circuitBreakerResetSecs: 60,
  resultRetentionHours: 24,
  identityMode: 'env' as const,
  approverId: 'loop-approver',
  approvalExecutionWindowSecs: 900,
  executorPollMs: 500,
  executorBatchSize: 5,
};

afterEach(() => {
  jest.useRealTimers();
  jest.restoreAllMocks();
});

test('backs off while the database is unavailable and resumes the normal interval when it is back', async () => {
  jest.useFakeTimers();
  const delays: number[] = [];
  const realSetTimeout = global.setTimeout;
  jest.spyOn(global, 'setTimeout').mockImplementation(
    (fn: Parameters<typeof setTimeout>[0], delay?: number) => {
      if (typeof delay === 'number') delays.push(delay);
      return realSetTimeout(fn as () => void, delay);
    },
  );

  let down = true;
  let connects = 0;
  const healthyClient = {
    query: async () => ({ rows: [], rowCount: 0 }),
    release: () => {},
    on() { return this; },
    removeListener() { return this; },
  } as unknown as PoolClient;
  const pool = {
    connect: async () => {
      connects++;
      if (down) throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), { code: 'ECONNREFUSED' });
      return healthyClient;
    },
    query: async () => ({ rows: [], rowCount: 0 }),
  } as unknown as Pool;

  clearLogs();
  const executor = createExecutor(pool, CFG, new ToolCatalog(), { call: jest.fn() });
  executor.start();

  // 500 → 1000 → 2000 → 4000 → 8000 → 16000 → 30000 (cap) → 30000
  for (let i = 0; i < 8; i++) await jest.advanceTimersByTimeAsync(delays.at(-1)!);
  expect(delays.slice(0, 9)).toEqual([500, 1000, 2000, 4000, 8000, 16000, EXECUTOR_MAX_BACKOFF_MS, EXECUTOR_MAX_BACKOFF_MS, EXECUTOR_MAX_BACKOFF_MS]);
  expect(connects).toBe(8); // one attempt per poll, not one per batch slot

  down = false;
  await jest.advanceTimersByTimeAsync(delays.at(-1)!);
  expect(delays.at(-1)).toBe(CFG.executorPollMs);

  const msgs = logs().map(l => l['msg']);
  expect(msgs.filter(m => m === 'executor: database unavailable; backing off')).toHaveLength(1);
  expect(msgs.filter(m => m === 'executor: database available again')).toHaveLength(1);
  expect(logs().filter(l => Number(l['level']) >= 50)).toHaveLength(0);

  await executor.stop();
});
