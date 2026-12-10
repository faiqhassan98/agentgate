# ADR 005 — Compare-and-set (CAS) state transitions

**Status:** Accepted

## Context

Multiple concurrent requests (approve + reject from different approvers, or
concurrent proposals with the same idempotency key after an ON CONFLICT DO
NOTHING race) can target the same `action_runs` row simultaneously.  Without
coordination, a later writer could overwrite a completed transition, leading
to invalid states or replayed side effects.

## Decision

Every state transition is a compare-and-set UPDATE:

```sql
UPDATE action_runs
   SET current_state = $newState, ...
 WHERE id = $runId AND current_state = $expectedState
RETURNING id
```

If `rowCount === 0` the row was already in a different state (concurrent winner
committed first), and the loser returns `STATE_CONFLICT` to its caller.  The
state machine's pure `transition()` function is called first to validate
whether the event is legal from the expected state; if not, it returns
`INVALID_TRANSITION` without touching the DB.

The pending_approval queue row is deleted in the same transaction as the
CAS UPDATE, so the queue never shows a resolved run.

## Consequences

- No advisory or row-level locking is needed for state transitions themselves
  (pg_advisory_xact_lock is used only for per-actor cap queries, not for CAS).
- Callers must handle `STATE_CONFLICT` and `INVALID_TRANSITION` as expected
  outcomes, not errors.  Route handlers map them to 409.
- The state machine (`machine.ts`) is kept pure (no I/O) and is fully covered
  by unit and property-based tests.
