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

- If the existing run is in a **terminal state** (`executed`, `failed`,
  `blocked`, `rejected`, or `expired`) **and the payload hash matches**, the
  gateway returns the stored outcome. A different payload hash always returns
  409 first.
- If the existing run is in-flight (non-terminal) and the **payload hash
  matches**, the gateway returns the current status (idempotent read).
- If the payload hash **does not match**, the gateway records an
  `idempotency_mismatch` audit event and returns 409.

**Mismatch cap (soft).** The mismatch cap (10 events per actor per 5 minutes)
is a soft cap: the check is a COUNT query run before the write, so a burst of
concurrent mismatches can overshoot by as many concurrent requests as arrive
between the count and the write. The cap is a DoS mitigation, not an exact
guarantee. The in-transaction escalation and grind caps are serialised by a
per-actor `pg_advisory_xact_lock` and remain exact.

**Stored payload only.** The payload encrypted at proposal time is the
authoritative payload for execution. The executor must retrieve and decrypt
it from the gateway — it must never be re-sent in a retry request. This
prevents payload substitution between proposal and execution.

**`outcome_unknown` (planned, Weekend 3).** `outcome_unknown` is not yet
in the state machine. When implemented: if the executor acknowledgement is
lost (no `execution_succeeded`/`execution_failed` event within the TTL), the
TTL expiry job marks the run `outcome_unknown`. This state is terminal; the
agent must re-propose with a new idempotency key to retry.

## Consequences

- A 503 response can follow a write that already committed (e.g. the DB write succeeded but the connection dropped before the response was sent), so clients MUST retry with the same `idempotency_key` rather than treating 503 as evidence that no write occurred.
- Executors must implement idempotent invocations to handle at-least-once delivery.
- The mismatch cap can be exceeded by a small burst; operators should treat
  sustained 409 rates as a signal to investigate, not as a hard enforcement
  ceiling.
- Once `outcome_unknown` is implemented, it will be an expected steady-state
  event under crash recovery, not an error.
