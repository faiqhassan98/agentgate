# ADR 015 — Executor two-phase claim via execution_claimed_at

**Status:** Implemented (Weekend 3)

## Context

Once a run reaches `approved` or `executing` (auto-allow path), an executor worker must
call the GitHub connector. Two constraints are in tension:

1. **Atomicity**: the claim must be atomic — two executor instances must not both process
   the same run.
2. **Short transactions**: a DB transaction must not be held open during a network call
   (10 s timeout), as that monopolises a connection and blocks the sweeper.

## Decision

Use `FOR UPDATE SKIP LOCKED` for mutual exclusion within a short transaction, and
introduce `execution_claimed_at TIMESTAMPTZ NULL` on `action_runs` as a persistent
"claimed by executor" marker.

**Phase 1 (short transaction, committed before network call):**
- SELECT the run with `FOR UPDATE SKIP LOCKED`
- Verify payload integrity (rehash)
- For `approved` runs: fire `start_execution` via `applyEventTx` (state machine CAS)
- SET `execution_claimed_at = clock_timestamp()`
- COMMIT

**Phase 2 (outside transaction):**
- Call the GitHub connector

**Phase 3 (new transaction):**
- Record `execution_succeeded` or `execution_failed` via `applyEventTx`

## Why not hold a transaction across the network call?

Holding a PG transaction open during a network call ties up a pool connection and
the audit chain-head lock window for up to 10 s. Under load, this would exhaust
the pool before any single call times out.

## Crash recovery

If the executor crashes after Phase 1 but before Phase 3, the sweeper's
`executingStaleSeconds` staleness check on `updated_at` eventually marks the run
`outcome_unknown`. The state machine accepts late `execution_succeeded` /
`execution_failed` events from `outcome_unknown`, so a recovered executor can
still record outcomes.

## Why not an execution_jobs table (ADR 003)?

ADR 003 proposed a separate table. The `execution_claimed_at` column achieves the
same mutual exclusion with one fewer table and no foreign-key maintenance. The
existing `FOR UPDATE SKIP LOCKED` pattern (from the sweeper) is reused directly.

## Consequences

- `executing AND execution_claimed_at IS NULL` exactly identifies auto-execute runs
  not yet claimed by any executor instance.
- For `approved → executing` transitions, `execution_claimed_at` is set in the same
  transaction as `applyEventTx(start_execution)`, so it is never `NULL` after
  Phase 1 commits for that path.
- The partial index `action_runs_executor_executing_idx` covers unclaimed executing
  runs efficiently.
