/**
 * The process-wide byte budget (src/db/byteBudget.ts, src/db/fairGate.ts): never
 * more than its capacity held, every waiter served (no starvation in either class,
 * none for large requests), no deadlock between a small pool and transactions, and
 * no nested loads. Also: the streamed canonical form used for hashing.
 */
import { createHmac } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import fc from 'fast-check';
import { FairGate, URGENT_STREAK } from '../src/db/fairGate';
import { byteBudget_TEST_ONLY, POOL_LOADERS, withinBudget, withUrgentLoads } from '../src/db/byteBudget';
import { EVENT_READ_BUDGET_BYTES } from '../src/db/sizeLimits';
import { canonicalize, canonicalizeTo, hmacCanonical } from '../src/audit/canonical';

const tick = () => new Promise<void>(r => setImmediate(r));

describe('FairGate', () => {
  it('never holds more than its capacity, serves everyone, and ends empty', async () => {
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ weight: fc.integer({ min: 1, max: 15 }), urgent: fc.boolean(), hold: fc.nat(3) }), { maxLength: 40 }),
      async reqs => {
        const gate = new FairGate(10);
        let served = 0;
        await Promise.all(reqs.map(async r => {
          const release = await gate.acquire(r.weight, r.urgent);
          expect(gate.held).toBeLessThanOrEqual(10);
          for (let i = 0; i < r.hold; i++) await tick();
          release();
          release(); // twice does nothing
          served++;
        }));
        expect(served).toBe(reqs.length);
        expect([gate.held, gate.waiting]).toEqual([0, 0]);
        expect(gate.peak).toBeLessThanOrEqual(10);
      }), { numRuns: 200 });
  });

  it('urgent first, but an ordinary waiter gets its turn after a few; a large one is not overtaken', async () => {
    const gate = new FairGate(10);
    const order: string[] = [];
    const first = await gate.acquire(10);
    const waits = [
      ...Array.from({ length: 12 }, (_, i) => gate.acquire(10, true).then(r => { order.push(`u${i}`); r(); })),
      gate.acquire(10).then(r => { order.push('large'); r(); }),
      gate.acquire(1).then(r => { order.push('small'); r(); }),
    ];
    first();
    await Promise.all(waits);
    expect(order.indexOf('u0')).toBe(0);
    expect(order.indexOf('large')).toBe(URGENT_STREAK);
    expect(order.indexOf('small')).toBeGreaterThan(order.indexOf('large'));
  });
});

/** A pool of `max` fake connections whose queries take a tick. */
function fakePool(max: number): { pool: Pool; connect: () => Promise<PoolClient>; peakOut: () => number } {
  let out = 0;
  let peak = 0;
  const waiting: Array<() => void> = [];
  const connect = async (): Promise<PoolClient> => {
    while (out >= max) await new Promise<void>(r => waiting.push(r));
    out++;
    peak = Math.max(peak, out);
    return {
      query: async () => { await tick(); return { rows: [] }; },
      release: () => { out--; waiting.shift()?.(); },
      on: () => undefined, off: () => undefined, removeListener: () => undefined, once: () => undefined,
    } as unknown as PoolClient;
  };
  return { pool: { totalCount: 0, connect } as unknown as Pool, connect, peakOut: () => peak };
}

describe('withinBudget', () => {
  const { bytes, loaders } = byteBudget_TEST_ONLY;
  const load = async (c: Pool | PoolClient) => (await c.query('x')).rows;

  it('two connections, transactions and pool loads together: all finish, the budget and the loader slots hold', async () => {
    const { pool, connect } = fakePool(2);
    let done = 0;
    let live = 0;
    const one = (c: Pool | PoolClient, cost: number) => withinBudget(c, cost, async d => {
      live += cost;
      expect(live).toBeLessThanOrEqual(EVENT_READ_BUDGET_BYTES);
      return load(d);
    }, () => { live -= cost; done++; });
    // Transactions hold a connection and then need the budget; pool loads need both.
    const tx = async () => { const c = await connect(); try { await one(c, EVENT_READ_BUDGET_BYTES); await one(c, 1000); } finally { c.release(); } };
    await Promise.all([
      ...Array.from({ length: 30 }, () => one(pool, EVENT_READ_BUDGET_BYTES)),
      ...Array.from({ length: 30 }, () => tx()),
      ...Array.from({ length: 30 }, (_, i) => withUrgentLoads(() => one(pool, 1 + i * 100_000))),
    ]);
    expect(done).toBe(30 + 60 + 30);
    expect([bytes.held, bytes.waiting, loaders.held, loaders.waiting]).toEqual([0, 0, 0, 0]);
    expect(loaders.peak).toBeLessThanOrEqual(POOL_LOADERS);
  });

  it('a handler that returns a promise is refused (a nested load would deadlock), and everything is released', async () => {
    const { pool } = fakePool(2);
    await expect(withinBudget(pool, 10, load, async () => 1)).rejects.toThrow(/must be synchronous/);
    await expect(withinBudget(pool, 10, async () => { throw new Error('query failed'); }, () => 1)).rejects.toThrow('query failed');
    await expect(withinBudget(pool, 10, load, () => { throw new Error('handler failed'); })).rejects.toThrow('handler failed');
    expect([bytes.held, loaders.held]).toEqual([0, 0]);
  });
});

describe('streamed canonicalization', () => {
  const pieces = (v: unknown): string => { let s = ''; canonicalizeTo(v, p => { s += p; }); return s; };
  const attempt = (f: () => string) => { try { return { ok: f() }; } catch (e) { return { error: (e as Error).message }; } };

  it('writes exactly what canonicalize returns, and throws for the same values', () => {
    const odd = fc.constantFrom<unknown>(undefined, NaN, Infinity, -0, 1n, new Date(0), new Date(NaN), () => 1, Symbol('s'), { a: undefined }, [undefined]);
    fc.assert(fc.property(fc.oneof(fc.jsonValue(), fc.dictionary(fc.string(), fc.oneof(odd, fc.jsonValue())), fc.array(odd), odd), v => {
      expect(attempt(() => pieces(v))).toEqual(attempt(() => canonicalize(v)));
    }), { numRuns: 1000 });
    let deep: unknown = 1;
    for (let i = 0; i < 2000; i++) deep = [deep];
    expect(attempt(() => pieces(deep))).toEqual(attempt(() => canonicalize(deep)));
  });

  it('hashes to the same HMAC, also across chunk boundaries and characters outside the BMP', () => {
    fc.assert(fc.property(fc.array(fc.string({ unit: 'binary', maxLength: 50 }), { maxLength: 50 }), fc.nat(3), (a, n) => {
      const v = { a, pad: '😀é'.repeat(n * 20_000 + 1) };
      expect(hmacCanonical('key', v)).toBe(createHmac('sha256', 'key').update(canonicalize(v)).digest('hex'));
    }), { numRuns: 100 });
  });
});
