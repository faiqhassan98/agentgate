/**
 * Single source of truth for wall-clock SQL expressions.
 *
 * clock_timestamp() returns the wall-clock time and advances within a
 * transaction (unlike now()/CURRENT_TIMESTAMP which freeze at transaction
 * start). All temporal decisions in the gateway use this expression so the DB
 * is the single time authority.
 *
 * The COALESCE pattern lets tests inject a fixed timestamp while production
 * always derives time from the DB:
 *   COALESCE($n::timestamptz, clock_timestamp())
 *   - production: $n = NULL  → resolves to clock_timestamp()
 *   - tests:      $n = Date  → resolves to that Date (clock wins)
 *
 * Scope of the injected Clock:
 *   AFFECTED:  propose-time TTL (ttl_expires_at), policy windows (escalation,
 *              grind, rate-cap, mismatch, circuit-breaker), and audit timestamps
 *              via batchFlush.
 *   NOT AFFECTED:  approve and expire events.  Their `now: Date` is ALWAYS read
 *              from `clock_timestamp() AS db_now` in the same SELECT … FOR UPDATE
 *              that locks the action_runs row in applyEventTx.  The injected Clock
 *              has no effect on those paths — TTL checks at approval time are
 *              always DB-authoritative.
 */

/** SQL expression for the current wall-clock timestamp. Never freezes within a tx. */
export const CLOCK_TIMESTAMP_SQL = 'clock_timestamp()';

/**
 * SQL expression that resolves to the injected clock override when non-NULL,
 * or clock_timestamp() when NULL (production).
 * @param param - a $N placeholder string, e.g. '$2'
 */
export const coalesceNow = (param: string): string =>
  `COALESCE(${param}::timestamptz, clock_timestamp())`;

/**
 * SQL expression for a PostgreSQL interval from a seconds value held in a param.
 * @param param - a $N placeholder string, e.g. '$3'
 */
export const intervalSecs = (param: string): string =>
  `make_interval(secs => ${param})`;

/**
 * SQL expression for the start of a time window: now (or the injected clock) minus
 * a number of seconds. Compare created_at with it.
 *
 * It is a scalar subquery on purpose. clock_timestamp() is volatile, so PostgreSQL
 * evaluates a bare `now - interval` again for every row and can't use it as an index
 * condition: the query then reads all the history it was meant to skip. A subquery is
 * evaluated once, before the scan, and can be one.
 *
 * The planner doesn't know its value and assumes that a third of the rows are in the
 * window, so for an agent with most of the rows a plain count still reads the whole table.
 * A count compared with a limit therefore stops there, newest first:
 *   SELECT count(*) FROM (SELECT FROM t WHERE ... ORDER BY created_at DESC LIMIT n) w
 * with n the smallest count that decides. (Without statistics it may read the whole
 * window first, never more.) See test/limitWindows.integration.test.ts.
 * @param nowParam - a $N placeholder for the injected clock (NULL in production)
 * @param secsParam - a $N placeholder for the window in seconds
 */
export const windowStart = (nowParam: string, secsParam: string): string =>
  `(SELECT ${coalesceNow(nowParam)} - ${intervalSecs(secsParam)})`;
