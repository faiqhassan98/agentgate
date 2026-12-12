# ADR 003 — Planned execution_jobs table with FOR UPDATE SKIP LOCKED + lease

**Status:** Planned (not yet implemented; targeted for Weekend 3)

## Context

Once a run reaches the `approved` state, a connector worker must execute the
tool call against the external system (GitHub, etc.).  Multiple worker
processes may run concurrently for throughput.  Work must not be claimed twice,
and a crashed worker must not leave work stuck forever.

## Decision

Introduce an `execution_jobs` table (separate from `pending_approval`).  Worker
processes claim a row with:

```sql
SELECT id FROM execution_jobs
WHERE status = 'ready' AND lease_expires_at < NOW()
ORDER BY created_at
FOR UPDATE SKIP LOCKED
LIMIT 1
```

`FOR UPDATE SKIP LOCKED` prevents any other worker from seeing the same row.
The claiming worker sets `lease_expires_at = NOW() + interval '30 seconds'`
in the same transaction; on completion it transitions the run to `executed` or
`failed` via `applyEvent` and deletes the job row.

A separate TTL/expiry job sweeps rows where `lease_expires_at < NOW() - 60s`
back to `status = 'ready'` so a crashed worker's claim is reclaimed
automatically.

## Consequences

- Workers are stateless and can scale horizontally without coordination.
- A stuck worker reclaims within ~90 seconds (lease + sweep interval).
- The `execution_jobs` table is distinct from the `pending_approval` state in `action_runs`; the latter is a human-approval queue tracked via a partial index, while the former is a machine-work queue with leases.
- Security invariant 5 (re-hash before execution) is enforced inside the
  worker: `rehashStoredPayload(keyRing, keyId, ciphertext, aad)` must equal
  the stored `payload_hash` or the job is failed without executing.
