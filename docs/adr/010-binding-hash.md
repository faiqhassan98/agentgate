# ADR 010 — Binding hash covers tool identity and catalog version

**Status:** Accepted

## Context

The original `payload_hash` was `sha256(canonicalize(payload))`.  An approver
who views the detail screen sees the tool name and payload, but the hash they
approve covers only the payload.  This means:

1. An attacker who can mutate `action_runs.tool_name` or `action_runs.catalog_version`
   in the database cannot be detected via the payload hash alone — the hash is
   unchanged even though the semantic meaning of the approval has changed.
2. The GCM AAD bound only `(actorId, idempotencyKey)`, so a ciphertext could
   be moved to a different `(tool_name, catalog_version)` row without failing
   decryption.
3. There was no mechanism to detect that a tool catalog had changed since the
   run was proposed, potentially making a formerly-safe action now dangerous.

## Decision

### Binding hash

```
binding_hash = sha256(canonicalize({ v: 1, catalog_version, payload, tool_name }))
```

- **`v: 1`** — domain-separation version.  Future receipt-signing schemes can
  change this to `v: 2` without colliding with existing hashes.
- **`catalog_version`** — the sha256 of the loaded tool catalog JSON at proposal
  time (`config.catalogVersion`), or `null` if no catalog was loaded.
- Canonical JSON sorts keys, so the wire order of fields is irrelevant.
- The binding hash replaces `payload_hash` in `action_runs`, `pending_approval`,
  and `audit_events` with no schema change (the column type `CHAR(64)` is
  unchanged; dev DBs are wiped on first deploy, so no dual-format migration is
  needed).

### AAD extension

The GCM Additional Authenticated Data is extended from

```
${actorId.length}:${actorId}${idempotencyKey.length}:${idempotencyKey}
```

to

```
${actorId.length}:${actorId}${idempotencyKey.length}:${idempotencyKey}
${toolName.length}:${toolName}${cv.length}:${cv}
```

where `cv = catalogVersion ?? ''` (null encoded as empty string; length-prefixed
so `("t","") != ("","t")`).  Decrypting a ciphertext with a different
`(toolName, catalogVersion)` pair fails with a GCM authentication error.

### CATALOG_CHANGED

When `POST /approval/:id/approve` is called, the gateway compares the run's
`catalog_version` with the active `config.catalogVersion`.  If they differ,
it fires a `catalog_mismatch` machine event, which transitions
`pending_approval → failed` using the existing `'failed'` audit event type with
`metadata.reason = 'CATALOG_CHANGED'`.  The ciphertext is erased, and the
route returns `409 CATALOG_CHANGED`.  Other states continue to return
`INVALID_TRANSITION`.

### Integrity check on approve

Before calling `applyEvent`, the approve service decrypts the stored ciphertext
and recomputes the binding hash.  If it does not match `action_runs.payload_hash`,
the approval is refused with `409 PAYLOAD_INTEGRITY_FAILED` (no state change).
This catches DB-level tampering even when the GCM tag does not catch it
(e.g. if `catalog_version` or `tool_name` was changed but the ciphertext was
left intact so decryption would otherwise succeed with the original AAD).

The same integrity check was added to `GET /approval/:id/detail` (previously
it used `sha256(canonical_plaintext)` rather than the binding hash).

### Idempotency

The idempotency comparison already uses `payload_hash`; with the binding hash
covering `tool_name` and `catalog_version`, the same idempotency key with a
different tool produces `409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH` automatically.

## Consequences

- Moving a ciphertext to a different tool or catalog version row is detectable
  via the GCM auth tag failure (AAD mismatch).
- An approver whose detail screen shows `tool_name = "close_issue"` and
  `catalog_version = "abc123"` knows that is exactly what the binding hash
  covers — there is no gap between what they see and what they sign.
- `payload_hash` is renamed to `binding_hash` in the HTTP API
  (`/approval/:id/detail` response, `/approval/:id/approve` body).
- `rehashStoredPayload` now takes `toolName` and `catalogVersion` to recompute
  the binding hash rather than the payload-only hash.
