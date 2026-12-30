/**
 * The one rule for reading a circuit_breaker row, as SQL, shared by the policy
 * rule (policy/rules/circuitBreaker.ts), the executor (executor/worker.ts) and
 * GET /circuit-breakers (routes/audit.ts), so what the UI shows is what the
 * gateway does.
 *
 * A trip the gateway writes ends CIRCUIT_BREAKER_RESET_SECONDS after it starts
 * (connectors/circuitBreakerWriter.ts). A row marked tripped with no reset_at,
 * or one further ahead than that (+ 2 s), was not written by this gateway (the
 * database login can write the table; migration 030 bounds it to one day): it
 * is ignored, so such a row can't block a tool for good.
 *
 * `t` is the table or alias, `now` an SQL timestamp expression and `resetSecs`
 * an SQL integer expression (a parameter). All three come from code, never from
 * a request.
 */
export function breakerBlocksSql(t: string, now: string, resetSecs: string): string {
  return `COALESCE(${t}.tripped AND ${t}.reset_at > ${now}
                   AND ${t}.reset_at <= ${now} + make_interval(secs => ${resetSecs}::int + 2), false)`;
}

/** The row is marked tripped, but the gateway ignores the trip (no end, or one beyond the limit). */
export function breakerIgnoredSql(t: string, now: string, resetSecs: string): string {
  return `COALESCE(${t}.tripped AND (${t}.reset_at IS NULL
                   OR ${t}.reset_at > ${now} + make_interval(secs => ${resetSecs}::int + 2)), false)`;
}
