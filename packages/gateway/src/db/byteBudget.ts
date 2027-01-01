/**
 * One process-wide byte budget for loading rows the database login can make
 * large (audit events, stored receipts, execution results). Each read is bounded
 * on its own; this bounds all of them together, so concurrent requests can't add up.
 *
 * A load holds the budget from just before its query until its rows have been
 * handled. Handling is a synchronous callback that keeps only what it needs, so
 * a holder never waits for anything but its own query:
 *  - no nested loads: a callback can't await (a returned promise is refused);
 *  - the connection comes first, the budget second. A load on a pool checks its
 *    connection out before it asks for the budget, so a holder never waits for a
 *    connection that a transaction waiting for the budget is holding. At most
 *    POOL_LOADERS such loads hold a connection at once, so waiting loads don't
 *    empty the pool.
 *
 * Loads on a checked-out client (their transaction may hold locks) and the
 * executor's (withUrgentLoads) go first; the rest still get turns (fairGate.ts).
 *
 * A load of a request whose client has gone is given up (ReadAbandonedError) while it waits or
 * before it starts, never once its query is sent. Only ordinary loads on a pool: not the
 * executor's, and not those on a checked-out client, whose transaction may write
 * (src/db/readAbort.ts).
 *
 * The budget is one event at the size limit. Parsed, such an event can take about
 * 20 times its text (an array of millions of empty objects): measured, one needs
 * about 320 MB of heap (docs/operations.md, "Memory").
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Pool, PoolClient } from 'pg';
import { SafeMessageError } from '../logging/safeError';
import { FairGate } from './fairGate';
import { withClient } from './pool';
import { ReadAbandonedError, readSignal } from './readAbort';
import { EVENT_READ_BUDGET_BYTES } from './sizeLimits';

export const POOL_LOADERS = 3;

const bytes = new FairGate(EVENT_READ_BUDGET_BYTES);
const loaders = new FairGate(POOL_LOADERS);
const urgentLoads = new AsyncLocalStorage<true>();

/** Loads started inside `fn` go before ordinary ones (the executor's polls). */
export function withUrgentLoads<T>(fn: () => Promise<T>): Promise<T> {
  return urgentLoads.run(true, fn);
}

/** Test-only: the gates (what is held now, and the peak). */
export const byteBudget_TEST_ONLY = { bytes, loaders };

const ABANDONED = Symbol('abandoned');

type Db = Pool | PoolClient;
/** A pool (it counts its connections), as opposed to a checked-out client. */
const isPool = (db: Db): db is Pool => 'totalCount' in db;

/**
 * Runs `load` (one query, about `cost` bytes of rows) and hands its rows to
 * `handle`, holding `cost` of the budget until `handle` returns. `handle` must be
 * synchronous and must not keep the rows, only what it needs from them.
 */
export async function withinBudget<R, T>(
  db: Db, cost: number, load: (db: Db) => Promise<R[]>, handle: (rows: R[]) => T,
): Promise<T> {
  const pooled = isPool(db);
  const urgent = !pooled || urgentLoads.getStore() === true;
  const signal = urgent ? undefined : readSignal();
  // Given up: returned, not thrown, as withClient destroys a connection whose work threw, and this one is fine.
  const run = async (c: Db): Promise<T | typeof ABANDONED> => {
    const release = await bytes.acquire(cost, urgent, signal);
    if (release === null) return ABANDONED;
    try {
      const out = handle(await load(c));
      if (typeof (out as { then?: unknown } | null | undefined)?.then === 'function') {
        throw new SafeMessageError('withinBudget: the row handler must be synchronous (a nested load would deadlock)');
      }
      return out;
    } finally {
      release();
    }
  };
  let out: T | typeof ABANDONED;
  if (!pooled) out = await run(db);
  else {
    const leave = await loaders.acquire(1, urgent, signal);
    if (leave === null) throw new ReadAbandonedError();
    try {
      out = await withClient(db, run);
    } finally {
      leave();
    }
  }
  if (out === ABANDONED) throw new ReadAbandonedError();
  return out;
}
