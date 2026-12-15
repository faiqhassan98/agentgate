# ADR 014 — Recursive HMAC redaction, chain-head export, and incremental verifier

**Status:** Accepted — implemented in Weekend 2 remainder.

## Context

Three related audit-trail hardening concerns arrived together:

1. **Redaction**: the `audit_events.payload_redacted` column was always `null` (placeholder). Real
   payloads contain agent-controlled values including PII and attacker-chosen keys; storing them in
   plaintext in the audit log violates §2 invariants.

2. **Chain verification**: `verifyChain` loaded every event into memory in one pass. This fails for
   large chains and cannot be used in a streaming/paged CLI.

3. **Tail truncation**: a prefix of the HMAC chain is itself a valid chain, so an attacker who
   can delete rows from the tail cannot be detected without an external reference point.

4. **Approver detail view audit**: the detail view exposes the decrypted payload to approvers;
   this must leave an audit trail that is flood-protected and fail-closed.

## Decisions

### A. Inverted-default redaction (§2.10)

**Default is redact.** A field is kept plain in `payload_redacted` only when explicitly listed in
`ToolDef.auditPlainFields` (top-level field names) or resolved from the tool's `resourceKey`/
`resourceField` template placeholders. All other fields (strings, numbers, booleans) are replaced
with `"hmac:<first 16 hex of HMAC-SHA256(REDACTION_HMAC_KEY, JSON.stringify(value))>"`.

Object **keys** not in `schema.properties` are themselves tokenized — attacker-chosen keys from
invalid payloads must not appear in audit logs. Unknown tools → everything tokenized.

Plain-field string values still pass through the PII detector (`hasPiiPattern`). A PII hit
overrides the plain designation and produces a token.

`REDACTION_HMAC_KEY` env var: ≥ 32 chars, must differ from every `AUDIT_HMAC_KEYS` value.
Rotating it changes all tokens; old and new audit rows will not correlate after a rotation.

**Why**: the audit log must be safe to read by on-call engineers without exposing attacker-
controlled values or PII. Default-redact is the only approach that is correct for unknown tools and
payloads without requiring exhaustive sensitive-field enumeration.

### B. Incremental verifier (`createChainVerifier`)

`verifyChain` is refactored into `createChainVerifier(keyRing)` returning `{ feed(page), finish() }`.
State (`prevHash`, `prevSeq`, `total`, `failure`) is carried across pages. `verifyChain` becomes a
one-call wrapper so existing tests are unchanged.

**Why**: pagination is required for large chains; the CLI must verify without loading everything
into memory. The wrapper preserves the existing API surface.

### C. REPEATABLE READ READ ONLY snapshot for verification

The `verify-chain` CLI runs all steps (pagination, `audit_chain_head` comparison, `--head` file
check, `reconcileRunsWithChain`) inside a single `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`
transaction. Concurrent appends are invisible to the snapshot; they cannot cause false mismatches.

**Why**: without snapshot isolation, a concurrent append mid-verify could break the sequential
`seq_no` invariant when the verifier straddles a page boundary, producing a false failure.

### D. `DATABASE_URL_VERIFIER` only; no `--db` flag

Both `export-head` and `verify-chain` read `DATABASE_URL_VERIFIER` from the environment.
A `--db` command-line flag is intentionally omitted — connection strings on `argv` appear in
`ps` output and shell history, leaking passwords.

`export-head` previously used `DATABASE_URL` (the full app role). It was switched to
`DATABASE_URL_VERIFIER` because it only needs SELECT on `audit_chain_head` and `audit_events`,
both of which the verifier role already has.

**Why**: principle of least privilege for operator tooling. The verifier role (`agentgate_verifier`)
has SELECT-only grants; using a separate URL enforces that neither CLI ever needs the privileged
app URL.

### E. Signed chain-head export

The export object `{seq_no, event_hash, hmac_key_id, signature_key_id, exported_at, signature}`
is signed with `HMAC-SHA256(active_audit_key, canonicalize(all_fields_except_signature))`.
`exported_at` comes from DB `clock_timestamp()` so the timestamp is authoritative.

The file is written via a temp path (`<out>.tmp`, mode 0600) then renamed, so the final path is
never world-readable even transiently.

**Security note**: the machine running `verify-chain`/`export-head` holds `AUDIT_HMAC_KEYS`.
That key is sufficient to forge the entire chain. Exported heads must be stored off the database
host so that a DB compromise cannot produce a matching forged export.

Tail truncation without an export is not detectable (a prefix of the chain is itself valid).
With an exported head, truncation is caught when the event at `exported.seq_no` is missing.

### F. `detail_viewed` audit event

Written on **every** detail view (flood window removed in Fix 2/2). The audit write happens inside
the same transaction as the row lock (`SELECT ... FOR UPDATE`) and the payload decrypt.
If the audit write fails, the transaction is rolled back and 503 is returned — no payload is
ever returned without a corresponding audit event.

`payloadHash` for `detail_viewed` is the all-zeros sentinel (`'0' * 64`) because no payload hash
is applicable; the value satisfies the `'^[0-9a-f]{64}$'` DB constraint.

**Why**: approver access to plaintext payloads must be audited. Fail-closed prevents an audit
failure from silently returning sensitive data.

### G. Redaction token design notes

Redaction tokens (`hmac:<first 16 hex chars>`) are **deterministic** by design: equal plaintext
values produce equal tokens, enabling correlation queries across audit rows without exposing the
value. `REDACTION_HMAC_KEY` must therefore be treated like an audit key — it is sufficient to
reconstruct the token for any value an attacker already knows.

Strike counts (rate-cap, grind-cap, escalation-cap) are **accumulated over the run's whole
lifetime**, not reset between approval cycles. A run TTL of at most 7 days bounds the worst-case
count naturally. This is intentional: an agent that spams detail views cannot reset its strike
count by cycling through approval states.

An `export-head` on an **empty chain** (no audit events yet) produces `seq_no: 0`,
`event_hash: <GENESIS_HASH>`, and `hmac_key_id: ""` (empty string). The verify CLI treats a
genesis export as unconditionally valid — no event lookup is performed for `seq_no = 0`.

## Consequences

- `REDACTION_HMAC_KEY` is a new required env var. All existing tests that call `loadConfig()`
  must set it.
- Rotating `REDACTION_HMAC_KEY` breaks token correlation across the rotation boundary. Document
  this in the ops runbook.
- The `agentgate_verifier` DB role (migration 016) must be granted a login credential in
  `scripts/init-dev.sql` for local development; never in a migration.
- `detail_viewed` is added to the `chk_audit_events_event_type` CHECK constraint in migration 016.
  A test derives the allowed set from `pg_get_constraintdef` and asserts parity with the TypeScript
  `AuditEventType` union, so a future type addition will fail CI if the migration is forgotten.
