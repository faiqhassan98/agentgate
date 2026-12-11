# ADR 013 — catalog_mismatch maps to `failed`, not `rejected`

**Status:** Accepted  
**Date:** 2026-12-11

## Context

When a tool's catalog version at approval time differs from the version at
proposal time, the approve path detects the mismatch and must transition the
run to a terminal state.  Two terminal states were candidates:

- `rejected` — semantically "a human reviewer said no"
- `failed`   — semantically "the system could not complete the action"

## Decision

A catalog mismatch is treated as a **system-level failure** (`failed`), not a
human rejection (`rejected`).  The transition uses reason code
`CATALOG_VERSION_MISMATCH`.

## Rationale

1. **Semantic clarity.** `rejected` signals deliberate human refusal.  A
   version mismatch is not a human decision; the approver may have been acting
   on a stale interface.  Mapping it to `failed` keeps the semantic contract of
   `rejected` clean.

2. **Re-proposal path.** A `failed` run leaves the door open for the agent to
   re-propose with the current catalog version.  A `rejected` run carries
   stronger "do not retry" connotations in downstream tooling.

3. **Audit clarity.** The `reason` field on the audit event is
   `CATALOG_VERSION_MISMATCH`, giving operators precise signal without having
   to look at the payload.

## Consequences

- Agents MUST check the `reason` field on `failed` events to distinguish
  catalog mismatches from execution failures.
- Downstream alerting should not page on `failed` without checking `reason`.
- The state machine allows `pending_approval → failed` as a legal transition.
