# ADR 002 — TxAudit: deferred audit flush inside transaction

**Status:** Accepted

## Context

The original design appended the audit event immediately when the state
transition committed.  Because `appendAuditEvent` acquires a
`SELECT ... FOR UPDATE` lock on `audit_chain_head`, this lock was held from
the first audit write through to `COMMIT`, including the entire policy
evaluation (which can include advisory-lock contention, DB round-trips for
rate caps, etc.).  For actors with long-running policies, this serialised
unrelated actors on the chain-head lock.

## Decision

Introduce `TxAudit`: a lightweight in-memory buffer that collects
`AuditEventInput` values during the transaction and flushes them all in
collection order just before `COMMIT`.  The chain-head `FOR UPDATE` lock is
therefore held only during the brief flush phase, not across the full
policy evaluation.

If the transaction rolls back, the buffer is discarded with no DB side-effect
and no gap in `seq_no`.  The `idempotency_mismatch` audit event is the
deliberate exception: it uses its own separate committed transaction because
the outer transaction has already been rolled back.

## Consequences

- The chain-head lock window is reduced to microseconds per event (two INSERTs
  + one UPDATE), regardless of how long policy evaluation takes.
- Different actors acquire advisory locks on `hashtext(actorId)`, which are
  distinct for distinct actors, so they do not block each other on the chain
  head.
- `applyEventTx` accepts an optional `txAudit` parameter; callers that do not
  use deferred flushing (e.g. `applyEvent` standalone) continue to work
  unchanged.
