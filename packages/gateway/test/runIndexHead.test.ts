/** The run index's follower against a chain head that is no sequence number: it stops with an error, it never spins. */
import type { Pool } from 'pg';
import { RunIndex } from '../src/runIndex';
import { logger } from '../src/logger';

const keys = { activeKeyId: 'k1', keys: new Map([['k1', 'run-index-head-key-that-is-32-chars']]) };

function stub(head: () => unknown): { pool: Pool; sent: () => number } {
  let sent = 0;
  const query = async (sql: string) => {
    sent++;
    if (sql.includes('audit_chain_head')) return { rows: [{ seq_no: head(), head_seq: head(), event_hash: 'h', w_hash: 'h' }] };
    return { rows: [] };
  };
  const connect = async () => ({ query, on: () => undefined, removeListener: () => undefined, release: () => undefined });
  return { pool: { totalCount: 0, query, connect } as unknown as Pool, sent: () => sent };
}

let errors: jest.SpyInstance;
beforeEach(() => { errors = jest.spyOn(logger, 'error').mockImplementation(() => undefined); });
afterEach(() => { errors.mockRestore(); });

it('at the build: the build fails (and is retried later), the follower does not run', async () => {
  const { pool, sent } = stub(() => undefined);
  const idx = new RunIndex(pool, { keys, warnEntries: 10, refreshMs: 1000, followIntervalMs: 10 });
  idx.start();
  await new Promise(r => setTimeout(r, 150));
  expect(idx.indexState).toBe('building');
  expect(errors.mock.calls.some(c => (c[0] as { step?: string }).step === 'run_index_build')).toBe(true);
  expect(sent()).toBeLessThan(5);
  await idx.stop();
});

it('while following: each round ends at once and the index says it is behind', async () => {
  let seq: unknown = '0';
  const { pool, sent } = stub(() => seq);
  const idx = new RunIndex(pool, { keys, warnEntries: 10, refreshMs: 60_000, followIntervalMs: 60_000, reconcileIntervalMs: 60_000 });
  idx.start();
  await expect(idx.catchUp(50)).resolves.toBeDefined();
  while (idx.indexState !== 'ready') await new Promise(r => setTimeout(r, 5));
  seq = undefined;
  const before = sent();
  await expect(idx.catchUp(200)).rejects.toThrow('not a sequence number');
  expect(sent() - before).toBe(1);
  await idx.stop();
});

it('stopped after a failed build: the build is not tried again', async () => {
  jest.useFakeTimers({ doNotFake: ['nextTick', 'setImmediate', 'queueMicrotask', 'performance'] });
  try {
    const { pool, sent } = stub(() => undefined);
    const idx = new RunIndex(pool, { keys, warnEntries: 10, refreshMs: 60_000, followIntervalMs: 60_000, reconcileIntervalMs: 60_000 });
    idx.start();
    await jest.advanceTimersByTimeAsync(100);
    expect(errors.mock.calls.some(c => (c[0] as { step?: string }).step === 'run_index_build')).toBe(true);
    await idx.stop();
    const before = sent();
    await jest.advanceTimersByTimeAsync(20_000);
    expect(sent()).toBe(before);
  } finally { jest.useRealTimers(); }
});
