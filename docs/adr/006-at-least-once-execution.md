# ADR 006 — At-least-once execution and outcome deduplication

**Status:** Accepted

## Context

A tool execution is a side effect in the external world (file write, API call,
message send). The gateway must guarantee that every approved action whose
state reaches `executing` eventually produces an observable outcome, even if
the executor crashes mid-run. At the same time, an idempotency key ensures
the agent never re-proposes the same logical action twice — but it does not
prevent the executor from being called twice if a crash happens between the
execution and the state transition.

## Decision

**At-least-once delivery.** The gateway delivers each approved action to the
executor at least once. If the executor crashes or the state machine fails to
record the outcome, a background job retries the job (details in ADR 003 on
SKIP LOCKED job queues). The executor is responsible for making each
invocation idempotent on its side.

**Outcome deduplication via idempotency key.** When an agent re-proposes the
same `(actor_id, idempotency_key)` pair:

- If the existing run is in a **terminal state**, the gateway returns the
  stored outcome immediately without touching the payload.
- If the existing run is in-flight (non-terminal) and the **payload hash
  matches**, the gateway returns the current status (idempotent read).
- If the payload hash **does not match**, the gateway records an
  `idempotency_mismatch` audit event (capped at 10 per actor per 5 minutes)
  and returns 409.

**Stored payload only.** The payload encrypted at proposal time is the
authoritative payload for execution. The executor must retrieve and decrypt
it from the gateway — it must never be re-sent in a retry request. This
prevents payload substitution between proposal and execution.

**`outcome_unknown` on crash.** If the executor acknowledgement is lost
(no `succeeded`/`failed` event within the TTL), the action_run is marked
`outcome_unknown` via the TTL expiry job. This state is terminal; the agent
must re-propose with a new idempotency key to retry.

## Consequences

- Executors must implement idempotent invocations to handle at-least-once delivery.
- `outcome_unknown` is an expected steady-state event under crash recovery,
  not an error; agents should monitor and re-propose rather than alarming on it.
- The 10-mismatch cap prevents a rogue agent from flooding the audit log;
  it is enforced in-transaction so it cannot be bypassed by concurrency.
