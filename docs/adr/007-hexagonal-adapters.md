# ADR 007 — Hexagonal architecture: ports and adapters

**Status:** Accepted

## Context

The gateway core (state machine, policy engine, audit chain) must remain
independently testable without a running database, real tokens, or a real
clock. Early versions passed `GatewayConfig` directly into middleware and
services, which coupled the core to specific environment-variable-backed
implementations and made it difficult to inject fakes in tests.

## Decision

Apply the hexagonal (ports and adapters) pattern at every I/O boundary:

| Port (interface) | Default adapter | Test adapter |
|---|---|---|
| `IdentityProvider` | `EnvTokenIdentityProvider` (token hashes from config) | Inline `{ identify: ... }` stub |
| `Clock` | `systemClock` (`() => new Date()`) | Fixed `{ now: () => frozenDate }` |
| `ToolCatalog` | Loaded from `tools.json` at boot | Constructed per-test with `register()` |
| `Pool` | `new pg.Pool(...)` | `tinyPool` or stub `{}` |

**Rules:**

1. `createApp`, `createActionService`, `createApprovalService`, and
   `createPolicyEngine` accept all ports as parameters with sensible defaults.
2. No service or route may import an adapter module directly (e.g. `pg`,
   `EnvTokenIdentityProvider`) — it imports only the port interface.
3. `src/state-machine/machine.ts` stays pure (no ports at all).

## Consequences

- Tests instantiate the system with injected fakes, running in milliseconds
  with no network or file I/O.
- Adding a new adapter (e.g. a JWT identity provider, a remote clock) only
  requires implementing the port interface — no changes to the core.
- The indirection adds a small amount of wiring at startup; the trade-off is
  acceptable given the testability and future extensibility benefits.
