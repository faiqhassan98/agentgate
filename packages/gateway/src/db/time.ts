/**
 * Single source of truth for wall-clock SQL expressions.
 *
 * clock_timestamp() returns the wall-clock time and advances within a
 * transaction (unlike now()/CURRENT_TIMESTAMP which freeze at transaction
 * start). All temporal decisions in the gateway — TTL, window checks, audit
 * stamps — use this expression so the DB is the single time authority.
 *
 * The COALESCE pattern lets tests inject a fixed timestamp while production
 * always derives time from the DB:
 *   COALESCE($n::timestamptz, clock_timestamp())
 *   - production: $n = NULL  → resolves to clock_timestamp()
 *   - tests:      $n = Date  → resolves to that Date (clock wins)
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
