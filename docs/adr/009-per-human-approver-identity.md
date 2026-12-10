# ADR 009 — Per-human approver identity via IdentityProvider

**Status:** Proposed

## Context

v0.1 uses a single shared approver identity (`APPROVER_ID` / `APPROVER_TOKEN`).
Every approval or rejection is recorded with the same `approved_by` value in the
audit log, which means individual human approvers are indistinguishable after the
fact. This is acceptable for a single-operator deployment but inadequate when:

- Multiple humans share approver duty and individual accountability is required.
- The audit trail must attribute each decision to the person who made it.
- An approver's access needs to be revoked without rekeying every other approver.

## Decision

Introduce an `IdentityProvider` interface that the gateway calls during the
approval flow to resolve an incoming credential to a typed identity:

```typescript
export interface HumanIdentity {
  kind: 'human';
  personId: string;   // stable, non-reusable identifier (e.g. sub from OIDC)
  displayName?: string;
}

export interface IdentityProvider {
  resolveApprover(credential: string): Promise<HumanIdentity | null>;
}
```

The gateway wires this in at startup. The default implementation (`StaticIdentityProvider`)
reconstructs the existing behaviour: one token maps to one `APPROVER_ID`.
A `JwtIdentityProvider` (future) validates an OIDC access token and extracts
the `sub` claim as `personId`.

The `approverId` written to the audit log and to `action_runs.approved_by`
becomes `identity.personId`, not a shared credential identifier.

## Consequences

**Good:**
- Each approval/rejection carries the identity of the specific person who acted.
- Revoking one person's access does not affect others.
- The gateway interface is stable; the identity mechanism is a plug-in.

**Neutral:**
- The `IdentityProvider` contract must be stable before v0.1 ships connectors;
  changing `approverId` semantics after audit events exist breaks chain verification.

**Bad / deferred:**
- `StaticIdentityProvider` is the only implementation shipped in v0.1. The JWT
  implementation requires an OIDC issuer and token introspection, which are
  out of scope until Weekend 3.
- UI builders must pass a per-human credential on each approval request rather than
  a single shared bearer token; this changes the UI integration contract.

## Alternatives considered

**Multiple static tokens (one per human):** simple but requires redeployment to
add/remove approvers, and credentials still need rotating on departure. Rejected
in favour of a plug-in model that can grow to OIDC without changing the API.

**Session cookies:** shifts the auth boundary to the UI tier and requires CSRF
protection. Rejected; agentgate is a backend service and should stay credential-
agnostic at its boundary.
