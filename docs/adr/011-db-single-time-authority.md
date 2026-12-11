# ADR 011 — PostgreSQL as the single time authority

**Status:** Accepted  
**Date:** 2026-12-11

## Context

Multiple gateway instances running on different hosts will have JS clocks that drift against each other and against the database server. If TTL decisions (`approve`, `expire`) or audit timestamps are derived from `new Date()` on the application host:

- Two instances may disagree on whether a TTL has elapsed.
- NTP corrections can cause `created_at` to go backwards, breaking the monotonic ordering invariant of the HMAC audit chain.
- Rate-cap and escalation-cap windows computed in JS can differ between instances, potentially allowing a capped actor to bypass the cap by routing requests to different instances.

## Decision

**PostgreSQL (`clock_timestamp()`) is the single time authority.** Application code must not call `new Date()` or `Date.now()` for any temporal decision.

### Specific rules

1. **TTL base** (`ttl_expires_at`): computed in SQL as  
   `COALESCE($n::timestamptz, clock_timestamp()) + make_interval(secs => $ttl)`.  
   Production passes `NULL`; tests may pass a `Date` override.

2. **TTL check for `approve` / `expire`**: the repository reads `clock_timestamp() AS db_now` in the same `SELECT … FOR UPDATE` statement that locks the run row. This value is injected into the pure state machine as `now: Date`. The machine's `approve` and `expire` events have `now: Date` required (not optional) so a missing clock value is a compile-time error, not a silent pass.  
   **The injected `Clock` has NO effect on approve/expire TTL decisions.**  Passing an overridden `Clock` to `createApprovalService` does not alter the TTL comparison; `db_now` always comes from `clock_timestamp()` read at row-lock time.  Tests must move the stored `ttl_expires_at` via SQL (not via a fake `Clock`) to exercise the expiry path.

3. **Policy windows** (rate cap, escalation cap, grind cap, mismatch cap, circuit-breaker reset): all use `COALESCE($n::timestamptz, clock_timestamp())` in SQL.  
   The rate-cap minute bucket uses `DATE_TRUNC('minute', COALESCE($n::timestamptz, clock_timestamp()))`.

4. **Audit timestamps**: `batchFlush` reads `clock_timestamp()` in the same `SELECT … FOR UPDATE` statement that locks `audit_chain_head`.  
   - **Monotonic clamp**: if the previous event's `created_at` is later than `db_now` (NTP step-back), the batch is stamped with `max(db_now, prev_created_at)`.
   - **Test override**: when a `Clock` is injected, `clock.now()` is called *after* the lock query returns, preserving the spy-clock test invariant.

5. **Guard test** (`test/app-clock-guard.test.ts`): greps `src/` for `new Date(` and `Date.now(` and fails CI on any use outside a small allowlist (the `Clock` abstraction implementation and DB-timestamp row parsing).

### Why `clock_timestamp()` not `now()`

`now()` / `CURRENT_TIMESTAMP` freeze at transaction start. `clock_timestamp()` advances during the transaction. For TTL and audit stamps we want wall-clock time at the moment the query executes, not the time the transaction began (which could be many milliseconds earlier under load).

### COALESCE pattern

```sql
COALESCE($n::timestamptz, clock_timestamp())
```

Production callers pass `NULL` → DB wall-clock.  
Test callers pass a `Date` → deterministic override.  
Single SQL path; no branching in application code.

## Consequences

- All temporal decisions are consistent across any number of instances.
- Tests can override time without forking the SQL query path.
- The monotonic clamp is the only place that reads `prev_created_at`; it is fetched in the same locked SELECT so there is no TOCTOU race.
- The pure state machine (`machine.ts`) remains I/O-free: it receives `now: Date` as data injected by the repository layer.
- Adding any new `new Date()` / `Date.now()` call in `src/` requires a matching allowlist entry in the guard test, making accidental regressions visible at CI time.
