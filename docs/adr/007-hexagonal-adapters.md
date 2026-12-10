# ADR 007 — Hexagonal architecture: ports and adapters

**Status:** Accepted (partial — repository layer is planned)

## Context

Key parts of the gateway — particularly the state machine, canonicalisation
logic, and pure policy rules — must be testable without a running database or
real credentials. Early versions passed `GatewayConfig` directly into
middleware and services, coupling them to specific environment-variable-backed
implementations.

Services (`ActionService`, `ApprovalService`) currently contain SQL and
depend on `pg` types directly. A repository layer that abstracts DB access
behind a port interface is a planned refactor (Weekend 3), not yet
implemented.

## Decision

Apply the hexagonal (ports and adapters) pattern at the boundaries that have
been extracted so far:

| Port (interface) | Default adapter | Test adapter |
|---|---|---|
| `IdentityProvider` | `EnvTokenIdentityProvider` (token hashes from config) | Inline `{ identify: ... }` stub |
| `Clock` | `systemClock` (`() => new Date()`) | Fixed `{ now: () => frozenDate }` |
| `ToolCatalog` | Loaded from `tools.json` at boot | Constructed per-test with `register()` |

`Pool` is threaded through as a parameter but is not behind a port interface;
integration tests use a real Postgres pool.

**What is independently testable today:**
- `src/state-machine/machine.ts` — pure function, no I/O, no ports.
- `src/audit/chain.ts` — pure canonicalisation and hashing.
- `src/policy/rules/` — pure functions; tests inject a `ToolCatalog` instance.

**What requires a real database:**
- `ActionService`, `ApprovalService`, and `state-machine/repository.ts`
  contain SQL and use `pg.PoolClient` directly. Their integration tests run
  against a live Postgres instance.

**Rules for the extracted ports:**

1. `createApp`, `createActionService`, `createApprovalService`, and
   `createPolicyEngine` accept all extracted ports as parameters with sensible
   defaults.
2. `src/state-machine/machine.ts` stays pure (no ports at all).

## Consequences

- The state machine, chain logic, and policy rules can be unit-tested without
  Postgres, running in milliseconds.
- The service layer still requires integration tests against a real database
  until the repository layer is extracted.
- Once the repository layer lands, service tests can inject an in-memory
  repository, further narrowing the integration test surface.
