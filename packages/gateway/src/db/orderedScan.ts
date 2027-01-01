/**
 * Reads that page or count action_runs by state must cost what they return, not what
 * the table holds. The indexes on (current_state, <order>) give exactly that, but the
 * planner only picks them while its statistics are right. Without them (a restored
 * database, or a flood since the last ANALYZE) it expects a few rows, and reads and
 * sorts every remaining one for each batch.
 *
 * orderedScan runs one such query with the alternatives off, for that query only:
 *  - enable_seqscan and enable_bitmapscan: they return no order;
 *  - enable_sort: with it on, an index on the state but in another order, plus a sort,
 *    can still win;
 *  - jit: compiling costs more than these small reads.
 * Then only an index that already gives the order is left. ("Off" makes a plan node very
 * expensive, not impossible: a query no index can serve still runs, only slowly.)
 *
 * On a pool: a short transaction of its own (SET LOCAL ends with it). On a
 * checked-out client: the caller is in a transaction, so a savepoint is rolled back
 * after the query, which puts the settings back for the rest of it. It also undoes what
 * the query wrote or locked: on a client, plain SELECTs only.
 */
import type { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import { withClient } from './pool';

const SETTINGS = 'SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off; SET LOCAL enable_sort = off; SET LOCAL jit = off';

export function orderedScan<R extends QueryResultRow>(db: Pool | PoolClient, sql: string, params: unknown[]): Promise<QueryResult<R>> {
  return withSettings<R>(db, SETTINGS, sql, params);
}

/**
 * Runs one query with only jit off. For many small index lookups whose total the planner
 * overestimates without column statistics: compiling then costs far more than the lookups
 * (50-290 ms, against 2-4 ms for 500 runs).
 */
export function withoutJit<R extends QueryResultRow>(db: Pool | PoolClient, sql: string, params: unknown[]): Promise<QueryResult<R>> {
  return withSettings<R>(db, 'SET LOCAL jit = off', sql, params);
}

async function withSettings<R extends QueryResultRow>(db: Pool | PoolClient, settings: string, sql: string, params: unknown[]): Promise<QueryResult<R>> {
  if (!('totalCount' in db)) {
    await db.query(`SAVEPOINT ordered_scan; ${settings}`);
    const res = await db.query<R>(sql, params); // on an error the caller rolls its transaction back
    await db.query('ROLLBACK TO SAVEPOINT ordered_scan; RELEASE SAVEPOINT ordered_scan');
    return res;
  }
  return withClient(db, async c => {
    try {
      await c.query(`BEGIN; ${settings}`);
      const res = await c.query<R>(sql, params);
      await c.query('COMMIT');
      return res;
    } catch (err) {
      try { await c.query('ROLLBACK'); } catch { /* withClient destroys the connection */ }
      throw err;
    }
  });
}
