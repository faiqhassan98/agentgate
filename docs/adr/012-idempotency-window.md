# ADR 012 — Idempotency Window and outcome_unknown State

**Status:** Accepted  
**Date:** 2026-12-11

## Context

The gateway guarantees idempotent propose semantics via a unique `(actor_id, idempotency_key)` index. A caller who re-proposes with the same key gets the existing run's state back rather than creating a duplicate.

This guarantee is bounded: once a run is physically deleted (past its retention period), the idempotency key is effectively released and a new run can be created. Callers must therefore not rely on idempotency beyond the retention window.

A second problem: runs stuck in `executing` have an ambiguous outcome. The executor may have succeeded, failed, or crashed before it could report back. The gateway cannot know which.

## Decisions

### 1. Idempotency guarantee lasts `RETENTION_DAYS`

The retention period is configured via `RETENTION_DAYS` (minimum 1, default 30 days).

- Terminal runs (`executed`, `failed`, `blocked`, `rejected`, `expired`) are eligible for purge after `COALESCE(retention_delete_at, updated_at + make_interval(days => RETENTION_DAYS))`.
- Callers MUST NOT rely on idempotency beyond this window.
- This is documented in `docs/design.md` and validated at startup.

### 2. `outcome_unknown` requires operator resolution and is NEVER auto-purged

Runs stuck in `executing` for longer than `EXECUTING_STALE_SECONDS` are transitioned to `outcome_unknown` by the background sweeper. This state means: **the gateway does not know whether the action succeeded or failed**.

`outcome_unknown` is a terminal state in the machine, but it has special treatment:

- It **accepts late results**: `execution_succeeded` → `executed`, `execution_failed` → `failed`, both recorded with `metadata.late = true` in the audit event.
- It is **never auto-purged** by `purgeTerminalRuns`. An operator must resolve the run manually or accept its late result before it can be cleaned up.
- An approve attempt on an `outcome_unknown` run returns HTTP 409 with `OUTCOME_UNKNOWN`.

### 3. Configuration bounds

| Variable | Min | Default | Description |
|---|---|---|---|
| `RETENTION_DAYS` | 1 | 30 | Days before terminal runs are eligible for purge |
| `EXECUTING_STALE_SECONDS` | 30 | 300 | Seconds before executing runs become outcome_unknown |
| `EXPIRY_SWEEP_INTERVAL_MS` | 1000 | 5000 | Sweeper poll interval (ms) |
| `EXPIRY_SWEEP_BATCH_SIZE` | 1 | 100 | Max runs processed per sweep cycle |

## Consequences

- Idempotency is bounded. Long-running agents must track their own run history.
- `outcome_unknown` runs accumulate until an operator provides late results or resolution is built. Monitor for them in production.
- Audit events for late results carry `{late: true}` metadata for observability.
