# ADR 009 — Per-human approver identity via IdentityProvider

**Status:** Accepted (implemented in Prompt 6)

## Context

v0.1 uses a single shared approver identity (`APPROVER_ID` / `APPROVER_TOKEN`).
Every approval or rejection is recorded with the same `approved_by` value in the
audit log, which means individual human approvers are indistinguishable after the
fact. This is acceptable for a single-operator deployment but inadequate when:

- Multiple humans share approver duty and individual accountability is required.
- The audit trail must attribute each decision to the person who made it.
- An approver's access needs to be revoked without rekeying every other approver.

## Decision

Introduce an `IdentityProvider` interface and an `identities` table (migration 017).

**IdentityProvider interface** (`src/auth/identity.ts`):

```typescript
export interface IdentityProvider {
  identify(req: Request): Promise<Identity | null>;
  requiresPreAuthGate?: boolean; // set true for DB-backed providers
}

export interface Identity {
  actorId: string;
  role: 'agent' | 'approver';
}
```

**Identity modes** (controlled by `IDENTITY_TABLE_MODE`):

- `env` (default): `EnvTokenIdentityProvider` — existing behaviour, two static
  bearer tokens from env vars. Unchanged from v0.1.
- `db`: `DbTokenIdentityProvider` — tokens are managed via the `manage-identity`
  CLI; each identity has its own bearer token.

**Token hashing** (`db` mode): tokens are `randomBytes(32).toString('hex')`
(256-bit entropy). The hash stored in the DB is `HMAC-SHA256(TOKEN_HMAC_PEPPER, token)`.
The pepper binds all hashes to the deployment, protecting against a DB-only
credential leak. It does **not** protect against offline brute-force: tokens are
256-bit random so brute-force is infeasible regardless. This is defence-in-depth,
not the primary security control. Rotating the pepper invalidates all existing tokens.
Rotation procedure: stop the gateway, set the new `TOKEN_HMAC_PEPPER`, re-run
`rotate`+`commit` (or `create`) for every identity to rehash with the new pepper,
then restart. No zero-downtime pepper rotation in v0.1 (planned).

**Token rotation** (two-slot): each identity has `token_hash` (active) and
`token_next_hash` (staging). Rotation: `rotate` stages a new token; `commit`
promotes it and clears the old one. Both slots are queried on each request so
the transition window has zero downtime.

**Identity state machine** (enforced by DB trigger):
- `id`, `role`, `created_at` are immutable.
- `token_hash` changes only via `commit` (must equal `old.token_next_hash`).
- `token_next_hash`: NULL → value (rotate), value → NULL (commit clear only).
- Rotate-twice (value → different value) is rejected.
- `disabled_at`: NULL → timestamp (disable). Re-enable is rejected.
- DELETE is rejected unconditionally.

**Auth path** (db mode):
1. IP gate `peekLimit()` checked before the DB lookup (requires `requiresPreAuthGate = true`
   on `DbTokenIdentityProvider`). Already-limited IPs are rejected with 429 without hitting
   the DB, preventing invalid-token floods from amplifying into DB queries.
2. Compute `HMAC(pepper, incoming_token)` once.
3. `SELECT … WHERE (token_hash = $1 OR token_next_hash = $1) AND disabled_at IS NULL`.
4. `timingSafeEqual` on fetched hash as defence-in-depth (always evaluated even if match found).
5. DB unavailable → 503, never 401.

**Identity audit events**: `identity_created`, `identity_rotated`, `identity_committed`,
`identity_disabled` are chained audit events written by the `manage-identity` CLI in the
same transaction as the identity change. `audit_events.action_run_id` is nullable only
for these four types (enforced by DB CHECK constraint).

**Self-approval prevention**: `state-machine/machine.ts` checks `approverId === run.actorId`
and the DB has `CHECK (approved_by <> actor_id)` on `action_runs`.

**manage-identity CLI** (`npm run manage-identity`):
- Commands: `create <id> --role <agent|approver>`, `rotate <id>`, `commit <id>`,
  `disable <id>`, `list`.
- Uses `DATABASE_ADMIN_URL` (superuser), never `DATABASE_URL`.
- New token printed once to stdout or `--token-file <path>` (created mode 0600, `wx` flag).
- Never logs tokens or hashes; `list` never shows hashes.

## Consequences

**Good:**
- Each identity has its own token; individual access can be revoked without
  rekeying all approvers.
- Each approval carries the specific `actorId` of the person who acted.
- Tokens are ephemeral bearer credentials; rotation requires no redeployment.
- The state machine and DB triggers make identity mutations auditable and
  tamper-resistant.

**Neutral:**
- `env` mode is unchanged; existing deployments are unaffected.
- `db` mode adds `TOKEN_HMAC_PEPPER` as an operational requirement.

**Honest limits:**
- No auth cache: every request queries the DB. Acceptable at the expected
  request rate for a human-approval workflow.

  > **Correction (2026-12-28):** this is no longer true. `DbTokenIdentityProvider`
  > (`packages/gateway/src/auth/dbIdentity.ts`) caches successful token checks in
  > memory, per gateway process, for `AUTH_CACHE_TTL_MS` (default 5000 ms, capped at
  > 30000 ms; `0` turns the cache off; at most 1000 entries). A cache hit skips the
  > database query, so a token keeps working for up to that long after `disable`, and an
  > old token for up to that long after a rotation is committed. Failed checks are not
  > cached.
- Tokens are 256-bit random; `TOKEN_HMAC_PEPPER` is defence-in-depth, not the
  primary security control.
- No OIDC/JWT integration in v0.1; identities are created and managed manually
  by an operator with `DATABASE_ADMIN_URL`.
- `env` mode will be refused in production (Prompt 7).

## Limits (v0.1)

- **Approver scope:** approvers are a trusted review role; agentgate does not enforce
  per-actor or per-team scoping of which approvers can approve which agents' requests.
  That is out of scope for v0.1.
- **Multi-tenancy:** identity namespacing and tenant isolation are roadmap items;
  v0.1 is a single-tenant deployment.
- **Pepper key ring:** `TOKEN_HMAC_PEPPER` is a single string in v0.1. A pepper key
  ring (enabling gradual rotation without downtime) is planned for a future version.
  For now, pepper rotation requires a maintenance window (stop gateway, re-create/rotate+commit
  all identities, restart).

## Alternatives considered

**Multiple static env tokens:** simple but requires redeployment to add/remove
approvers, and credentials still need rotating on departure. Rejected.

**Session cookies:** shifts the auth boundary to the UI tier and requires CSRF
protection. Rejected; agentgate is a backend service.

**bcrypt/argon2 for token storage:** tokens are 256-bit random so a preimage
attack is infeasible. HMAC(pepper, token) is constant-time, adds no latency, and
achieves the same goal of binding hashes to the deployment. Accepted.
