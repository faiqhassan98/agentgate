# agentgate — locked design (v0.1)

Runtime execution control for tool-using AI agents: deterministic policy gates, human approval
bound to the exact payload, idempotent execution, tamper-evident audit trail.

## 1. Scope

**Solves:** unchecked tool calls, stale/modified approvals, duplicate side effects on retry,
missing audit trail, runaway agents (rate caps, circuit breakers), PII in audit logs.

**Does NOT solve:** prompt injection / tool-output injection (read results are untrusted),
semantic intent of payloads (schema shape only), multi-tenant RBAC / IAM, legal GDPR compliance,
observability platform, a compromised DB superuser (detectable via HMAC chain, not preventable).

**Stack:** TypeScript, Node.js, Express, PostgreSQL 16, Next.js (approval UI only), Docker Compose,
GitHub Actions, Jest + fast-check. Connector: GitHub only (Jira is out of v0.1).

## 2. Security invariants

1. Deterministic rules are the only path to auto-execute. The LLM/advisory signal can only escalate.
2. Two credentials: **agent** (propose, poll) and **approver** (approve, reject). Agent credentials
   can never hit approve/reject routes.
3. `actor_id` and `approved_by` come only from the authenticated identity, never the request body.
4. No self-approval: `approved_by <> actor_id` (enforced in machine + DB CHECK).
5. Execution uses the **stored** payload (`payload_encrypted`), re-hashed and compared with the
   approved `binding_hash`. Never a payload resubmitted by the agent.
6. **Binding hash** = `sha256(canonicalize({ v:1, catalog_version, payload, tool_name }))`.
   Covers the tool identity and catalog version so an approver cannot have their decision silently
   redirected to a different tool or a stale catalog. `v:1` is a domain-separation version for
   future receipt signing. Payload canonical JSON: depth ≤ 20, size ≤ 256 KB, sorted keys.
7. Every state transition is a compare-and-set on `current_state`. A concurrent loser gets
   `STATE_CONFLICT` (or `INVALID_TRANSITION` if it reads the state after the winner committed).
8. `audit_events` is append-only: triggers block UPDATE/DELETE/TRUNCATE; gateway_role is INSERT-only.
9. Audit chain: `event_hash = HMAC-SHA256(key, canonical(event incl. prev_event_hash))`. Key lives
   outside the DB. Appends serialised by a `FOR UPDATE` lock on `audit_chain_head`, taken
   through `audit_lock_head()`. `seq_no` comes from the head (not a sequence), so any gap =
   tampering. The database enforces the append discipline (migration 026): a row is accepted
   only at head + 1 with `prev_event_hash` = the head hash, and the database moves the head in
   the same statement. No role but the owner can write the head. A row appended without the key
   is never verified, so readers ignore it and alert, and later events still chain onto it.
10. Redaction uses HMAC-SHA256 with a secret key (not plain salted sha256). Applied recursively before
    anything is logged or written to `audit_events`.
11. Approval UI renders agent-controlled text as plain text only (no markdown, no `dangerouslySetInnerHTML`).
12. Token comparison: hash both values to fixed length, then `timingSafeEqual`. Refuse to boot without tokens.
13. The gateway's own database login, without the keys, can't cause an unauthorised execution or
    a forged record or receipt, and can't leave the gateway halted once the owner has run
    `rotate-app-login` (new password, every session default stored on the login removed in every
    database, the two timeouts restored, every session ended) and the gateway is restarted. As a
    best-effort second line, the gateway also removes its login's stored defaults at startup,
    except the two timeouts, which it bounds (`src/db/roleSettings.ts`). Every decision and every
    read of a run (status, result, approval screens, runs list, evidence, receipts) takes the run
    from its HMAC-verified audit events, never from the row alone: a run the chain can't prove
    is refused (`AUDIT_PROOF_FAILED`), and where the row differs, the chain wins
    (`src/audit/proof.ts`, `viewRun`). A stored receipt counts only if its signature verifies
    (`findReceipt`). No key the login can choose or insert first (receipt ids, an agent's
    idempotency key, a run's execution claim, a catalog version) can take the place of the
    gateway's own row (migration 028, keyed tags in `src/audit/tags.ts`). Idempotency follows
    the agent's verified `proposed` event, not the row (029). The database sets a run's
    `created_at`, caps its TTL and refuses future `updated_at` (029). Runs with no verified
    `proposed` event are left out of the run lists, never claimed by the executor and never
    swept (`src/audit/proposals.ts`). The executor, the sweeper and the pending and
    outcome_unknown lists find genuine runs through a per-instance run index (`src/runIndex`), so
    no number of junk rows hides them; the index is only a hint: the row's state and the full
    proof still decide every action. The database bounds the size of what the login can write to
    audit events and run columns, and every batched read of them is bounded by bytes (032). The audit key ids the gateway may use are listed in
    `audit_key_registry`, which only the database owner can write; the gateway refuses to start
    if a listed id is missing from its ring; retired ids stay listed, marked (030). Each listed
    id has a check value (an HMAC of a fixed text and the id, set once its earliest event
    verifies), and the gateway and every CLI that uses the ring refuse a wrong or missing one
    (031). Every database connection forces the session settings that change how stored events
    are read (DateStyle, TimeZone, client_encoding, ...) with startup options, which outrank role
    and database settings. A run is genuine only if its first `proposed` event verifies. The database bounds the circuit breaker
    and the read rate cap (030), and the gateway ignores a trip longer than its own reset time.
    Junk rows it can still leave, and how to clear them (`recover-runs`, every run state, plus
    the breaker and rate tables): docs/operations.md, "If the gateway's database login is
    compromised".

## 3. Data model (`migrations/`, 001–033)

- `action_runs` — mutable run state, idempotency key, payload hash, encrypted payload, TTL, retention date.
  The idempotency key is unique per (actor, key, `idem_tag`): the tag is an HMAC the gateway
  writes (028), so a row the database login inserts can't take an agent's key; runs from before
  028 are tagged `legacy`. Since 029 the database sets `created_at` (and the first `updated_at`)
  itself, refuses a TTL more than 7 days after `created_at`, and refuses an `updated_at` in the
  future. A partial index on `ttl_expires_at WHERE current_state = 'pending_approval'` serves the approval queue. (The `pending_approval` table was dropped in migration 015 — it was only written, never read, and could only drift.)
- `audit_events` — append-only, HMAC-chained, `seq_no` from `audit_chain_head`. `byte_size`
  (032), stored and computed by the database: the size of the variable columns, at most 16 MiB
  for new rows (older rows over it are kept and read without those columns, as junk).
- `audit_key_registry` (029) — the audit HMAC key ids that are genuine. Only the database owner
  writes it (`register-audit-keys`, `npm run migrate`); an id that was never registered protects
  nothing. A retired id stays, with `retired_at` set (030). `check_value` (031): an HMAC under the
  key of a fixed text and the id, never the key; a ring value that doesn't give it is refused.
- `audit_chain_head` — single row (`id = 1`), seeded with genesis `seq_no = 0`, hash `'0' * 64`. Moved only by the database as rows are stored (026).
- `circuit_breaker`, `rate_cap` — safety-control state. Bounded by the database since 030: counts
  (0..1000, 0..1,000,000), times finite and not ahead of its clock, a trip ends at most a day ahead.
- `tool_catalogs` (008) — append-only copy of every catalog version the gateway has loaded.
  One row per (version, content) since 028; other content under the gateway's version is reported.
- `identities` (017) — agent and approver identities for `IDENTITY_TABLE_MODE=db` (ADR 009).
- `approval_receipts` (020) — signed approval/rejection receipts, stored in the decision's own
  transaction. Since 027 any number of rows may name a decision (row `id` is the key); only one
  whose Ed25519 signature verifies for that decision event counts. Since 028 the database
  chooses `id` and `created_at`, and the gateway's receipt sits in the decision's slot:
  `(decision_seq_no, slot_tag)` is unique, and the tag is an HMAC (audit key of the decision
  event) over its seq_no and hash. Rows from before 028 (no tag) are those up to
  `receipt_legacy_cutoff.last_untagged_id`; untagged rows after it are never read.
- `audit_events` execution claims: one per (run, `claim_tag`) (028); only a claim that verifies
  makes a later claim a replay.
- `quorum_votes` (022) — one row per approver vote on a tier-3 run. An index only: quorum is
  counted from verified `quorum_vote` audit events.
- Run results (024) — encrypted tool output and sanitized failure details as columns on `action_runs`.
- Size limits (032, `NOT VALID`: rows already stored are kept) on the run and vote columns the
  login can write: catalog version, key ids, approver id and payload hash 128 bytes, encrypted
  payload 4 MiB, execution result 16 MiB. `repair_oversized_run_columns` (owner only) puts a
  genuine run's oversized mutable columns back within them.

GDPR: retention job deletes `action_runs` only. `audit_events` is never deleted; if erasure is legally
required, pseudonymise `actor_id`. README states this is a technical hook, not legal compliance.

## 4. State machine (implemented in `src/state-machine/machine.ts`)

```
proposed ──allow──▶ executing ──▶ executed | failed
    │                    ├── allowlist re-check or tripped breaker before the call ──▶ failed
    │                    ├── connector timeout / 5xx / network error on a write or destructive call ──▶ outcome_unknown
    │                    └── claimed and stale (EXECUTING_STALE_SECONDS) ──▶ outcome_unknown
    │ escalate
    ▼
pending_approval ──approve (TTL ok, binding_hash ok, not self)──▶ approved ──start (hash ok)──▶ executing
    │                                                                ├── start (hash mismatch) ──▶ failed
    │                                                                └── executor refuses before starting ──▶ failed
    │                                                                    (ciphertext check, quorum not met)
    ├── approve by actor itself ──▶ refused, state unchanged (SELF_APPROVAL_FORBIDDEN)
    ├── approve after the TTL ──▶ expired
    ├── catalog_mismatch (active catalogVersion ≠ run catalogVersion) ──▶ failed (CATALOG_CHANGED)
    ├── reject ─────────▶ rejected
    ├── TTL elapsed ────▶ expired
    └── hash mismatch ──▶ rejected (PAYLOAD_HASH_MISMATCH)
proposed ──block──▶ blocked
outcome_unknown ──late result from the in-flight call──▶ executed | failed
```
Terminal: executed, failed, blocked, rejected, expired. `outcome_unknown` is final for every
caller except a late result of the call already in flight; nothing else resolves or purges it.
`approved` has no reject, expire or cancel transition: an approved run waits for the executor
however long that takes, and the executor doesn't re-check the catalog version (only the
resource allowlist, against the current catalog).

## 5. Idempotency

- Agent **must** send `idempotency_key`; missing → `IDEMPOTENCY_KEY_REQUIRED`.
- Same key + same payload hash, run pending → return `{status: pending_approval, correlation_id, ttl_expires_at}`.
- Same key + same payload hash, run terminal → return the terminal result. No re-execution.
- Same key + different payload hash → `409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH` + audit event.
- New attempt = new key = full policy check again.
- The run for (actor, key) is the one named by the oldest `proposed` audit event for that actor
  and key whose HMAC verifies (migration 029); a run row alone, or a `proposed` event that doesn't
  verify, is never looked at. Requests for the same (actor, key) are serialised by a database
  advisory lock. The row's tag (an HMAC under `REDACTION_HMAC_KEY`, 028) only keeps rows unique,
  so changing `REDACTION_HMAC_KEY` or rotating the audit key doesn't end idempotency. If the
  matching event is under a registered key id this gateway doesn't hold, the request is refused
  (409) rather than run twice.

## 6. Policy engine

Run **all** rules, recording each verdict. Then: any `block` → blocked (first block's reason);
else any `escalate` → pending_approval (all escalate reasons recorded); else → auto-execute.
Do NOT return on the first escalate — a write with a bad schema must be blocked, not escalated.
Order matters only for which reason is reported first and for short-circuiting cheap blocks.

1. `circuitBreakerRule` — tool tripped → block `BLOCKED_CIRCUIT_OPEN`
2. `actionClassRule` — destructive → escalate `ESCALATED_DESTRUCTIVE_ACTION`; write → escalate
   `ESCALATED_WRITE_ACTION`; read → allow. A destructive action against a target that is not
   allowlisted is still blocked by rule 4, so only allowlisted destructive actions reach a human.
3. `parameterSchemaRule` — invalid → block `BLOCKED_SCHEMA_INVALID`
4. `resourceAllowlistRule` — target not allowed → block `BLOCKED_RESOURCE_NOT_ALLOWED`
5. `escalationCapRule` — ≥10 escalations / actor / 5 min → block `BLOCKED_ESCALATION_CAP`;
   >50 new write/destructive runs / actor / 10 min → block `BLOCKED_IDEMPOTENCY_GRIND`
   (reads are not counted and never grind-blocked)
6. `rateCapRule` — reads only: >200 / actor / tool / min → escalate `ESCALATED_RATE_CAP`.
   No write or destructive rate cap: those always escalate, so the escalation cap bounds them.
   Atomic: `INSERT ... ON CONFLICT DO UPDATE SET action_count = rate_cap.action_count + 1 RETURNING action_count`
7. `piiFieldCheckRule` — PII to out-of-scope tool → escalate `ESCALATED_PII_OUT_OF_SCOPE`.
   Key match is normalised + substring (`userEmail`, `e_mail`). Free-text fields (`description`, PR body)
   are pattern-scanned, not flagged by key name. Heuristic only — documented as such.
8. `advisorySignalRule` — confidence < threshold → escalate `ESCALATED_ADVISORY_SIGNAL`. Never allows.

Before any rule runs, a pre-INSERT flood guard rejects the proposal with `429 RATE_LIMITED`
and writes nothing (no run row, no audit event) when the actor has >1000 runs of any class in
the last 10 min. It is a cheap backstop; the in-transaction caps above stay authoritative.

All rule verdicts are stored in `audit_events.metadata.policy` on the event that leaves `proposed`
(`executing`, `escalated` or `blocked`). A `proposed` audit event is written when the run is
created.

## 7. Approval contract

- TTL is set at propose time from `TTL_DEFAULT_SECONDS` (integer in [1, 604800]; default 300 s = 5 min). Approval strikes are bounded by the run TTL — a run always terminates.
- Gateway returns immediately with `correlation_id` + `ttl_expires_at`; never holds the connection.
- Agent polls `GET /approval/:correlation_id`. **No webhooks in v0.1** (SSRF risk).
- `GET /approval/:id/detail` returns `{ payload, binding_hash, catalog_version, tool_name, … }` to approvers.
- `POST /approval/:id/approve` body: `{ binding_hash: "<64 hex chars>" }`. The approver must
  supply the `binding_hash` from the detail view — a payload-only hash is rejected.
- Before accepting an approval, the gateway decrypts the stored payload and recomputes the binding
  hash. Any DB-level tampering of `tool_name` or `catalog_version` causes GCM auth tag failure → 409.
- If the active `catalogVersion` changed since the run was proposed, approve fails closed with
  `CATALOG_CHANGED` (pending_approval → failed, ciphertext erased, audited).
- Approver detail view shows the real (decrypted) payload to authenticated approvers only;
  audit log stores only redacted values.
- **Redaction rule** (applied before writing `payload_redacted` to `audit_events`):
  Fields listed in `ToolDef.auditPlainFields` or resolved from `resourceKey`/`resourceField`
  placeholders are "plain" and kept as-is — except string values that match a PII pattern
  (email, phone, SSN) are always tokenized regardless of the plain-field designation.
  All other fields (strings, numbers, booleans) are replaced with
  `"hmac:<first 16 hex of HMAC-SHA256(REDACTION_HMAC_KEY, JSON.stringify(value))>"`.
  Object keys not present in `schema.properties` are themselves tokenized (attacker-chosen
  keys from invalid payloads must not appear in audit logs). Unknown tools → everything
  tokenized. Max nesting depth 20. Rotating `REDACTION_HMAC_KEY` changes all tokens — old
  and new audit rows will not correlate after a rotation.

## 8. Circuit breaker

5 errors in 60 s → trip; tripped → structured block; reset by cooldown only (`CIRCUIT_BREAKER_RESET_SECONDS`, default 300, at most 86400). There is no admin reset API. A trip that ends later than the instance's own reset time from now was not written by the gateway and is ignored (030).
Note: an agent can trip it deliberately (DoS on that tool) — accepted and documented.

## 9. Time authority

**PostgreSQL is the single time authority.** Application hosts must not use `new Date()` or
`Date.now()` for any temporal decision (TTL, windows, audit stamps). See ADR 011.

- **TTL base**: `COALESCE($n::timestamptz, clock_timestamp()) + make_interval(secs => $ttl)`.
  Production passes `NULL` (DB wall-clock); tests may pass a `Date` override. `clock_timestamp()`
  not `now()` — `now()` freezes at transaction start; `clock_timestamp()` advances.
- **TTL check for `approve`/`expire`**: repository reads `clock_timestamp() AS db_now` in the
  same `SELECT … FOR UPDATE` that locks the run row; injects it into the pure state machine as
  `now: Date` (required, fail-closed — missing value is a compile error, not a silent pass).
- **Policy windows** (rate cap, escalation cap, grind cap, mismatch cap, circuit-breaker):
  all use `COALESCE($n::timestamptz, clock_timestamp())`. Rate-cap minute bucket uses
  `DATE_TRUNC('minute', COALESCE(…))` so all instances share the same bucket boundaries.
- **Audit timestamps**: `batchFlush` reads `clock_timestamp()` in the same locked SELECT.
  **Monotonic clamp**: `max(db_now, prev_created_at)` protects against NTP step-backs.
  Injected test `Clock` is called *after* the lock query (spy-clock invariant preserved).
- **Guard test** (`test/app-clock-guard.test.ts`): fails CI on any new `new Date(` or
  `Date.now(` in `src/` outside the allowlist.

## 10. Verification and export

### Chain verification

`createChainVerifier(keyRing)` accepts pages of events via `feed(page)` and finishes with
`finish()`. Each call to `feed` resumes from the previous `prevHash`/`prevSeq`, so callers can
paginate without reloading the full chain. `verifyChain` is a wrapper for single-pass use.

The `verify-chain` CLI runs all verify steps inside **one REPEATABLE READ READ ONLY
transaction** so that concurrent appends cannot cause false mismatches. Steps:
1. Keyset pagination (`WHERE seq_no > $last ORDER BY seq_no LIMIT $batch`).
2. After all pages: compare with `audit_chain_head` (seq_no and hash must match).
3. If `--head <file>`: verify file signature (HMAC re-derivation), then check the DB event
   at `exported.seq_no` has the matching `event_hash`. A missing event means tail truncation.
4. `reconcileRunsWithChain`: finds runs whose `current_state` differs from the `metadata.to`
   field of their most recent state-changing audit event.
5. ROLLBACK the read-only transaction.

Connection: `DATABASE_URL_VERIFIER` only; missing → exit 2. The `agentgate_verifier` DB role
has SELECT on `audit_events`, `audit_chain_head` and `approval_receipts`, and column-level
SELECT on only these `action_runs` columns: `id`, `tool_name`, `actor_id`, `current_state`,
`created_at`, `updated_at`, `ttl_expires_at`, `correlation_id`, `catalog_version`,
`approved_by` (migration 016). It can't read payloads, results or any other column.

### Head export

`export-head` CLI writes `{seq_no, event_hash, hmac_key_id, signature_key_id, exported_at, signature}`.
Signature = `HMAC-SHA256(active_audit_key, canonicalize(fields_above_without_signature))`.
The file is written as `<path>.tmp` at mode 0600, then renamed into place so the final path
is never world-readable even transiently.

**Security note**: the host running `verify-chain` / `export-head` holds `AUDIT_HMAC_KEYS`,
which is the same key used to forge a chain. Exported heads must be stored off the database
host (e.g. a CI artifact, cold storage) so an attacker who compromises the DB cannot also
forge a matching export.

Tail truncation without an export file is not detectable: a prefix of the chain forms a valid
sub-chain. With an exported head, truncation is detected because the event at the exported
`seq_no` is missing from the DB.

## 11. Milestones

The weekend plan below is kept as written. Its checkboxes were not updated as work landed;
the README describes what is built, and its Known limits section lists what isn't done.

### Weekend 1 — DONE
Schema + triggers + roles + chain head; pure state machine; CAS repository; queue cleanup;
canonical JSON; HMAC chain writer + verifier; ReasonCode enum; unit, property and integration tests; CI.

### Weekend 2 — Approval + safety controls
- [x] Express app; auth middleware with separate agent/approver tokens (invariants 2, 3, 12)
- [x] `POST /actions` (propose), `GET /approval/:id` (poll), `POST /approval/:id/approve|reject`; `GET /approval/:id/detail` (approver)
- [x] Idempotency rules (§5): per-actor unique constraint, ON CONFLICT DO NOTHING, mismatch audit event
- [x] Encrypted payload storage (AES-256-GCM + AAD, key from env) + rehash helper; tool registry (tool_name → actionClass, riskTier)
- [ ] Policy engine with all 8 rules (§6) + rate cap atomic upsert + escalation cap + grind cap
- [x] Recursive HMAC redaction (§2.10)
- [ ] TTL expiry job (applies `expire` via `applyEvent`; also purges `rate_cap` rows older than 1 hour)
- [x] Chain-head export (`export-head` CLI + `src/audit/export.ts`): signed JSON
  `{seq_no, event_hash, hmac_key_id, signature_key_id, exported_at, signature}`, written
  atomically via temp file at mode 0600 then rename. Signature = HMAC-SHA256 of the
  canonical form; `exported_at` from DB `clock_timestamp()`. See §verification.
- [x] `verify-chain` CLI command: incremental `createChainVerifier` (feed/finish) across
  keyset-paginated pages inside a single REPEATABLE READ READ ONLY transaction.
  Checks chain continuity, `audit_chain_head`, optional `--head` file (signature + hash
  comparison), and `reconcileRunsWithChain`. Exit 0 = valid, 1 = failed, 2 = config error.
  Uses `DATABASE_URL_VERIFIER` only (never the privileged URL). See §verification.
- [x] `detail_viewed` audit event: written on every detail view; entire flow — lock,
  audit write, decrypt, hash verify — in one transaction. Audit failure → 503, no payload returned.
- [ ] Integration tests for each endpoint — route handlers must return 409 (not 500) for `STATE_CONFLICT` and `INVALID_TRANSITION` reason codes

### Weekend 3 — GitHub connector + failure injection
- [ ] GitHub connector: `get_issue` (read), `create_pull_request` (write), `close_issue` (destructive)
- [ ] Least-privilege token; precondition re-check before execution
- [ ] Circuit breaker wired to connector failures
- [ ] Failure-injection tests (all mocked in CI): timeout, bad schema, PII escalation, TTL expiry,
      duplicate idempotency key, circuit trip, payload swap, self-approval attempt

### Weekend 4 — UI + demo + README
- [ ] Next.js: pending queue (TTL countdown), action detail (plain-text payload), audit log view
- [ ] `docker compose up` full demo
- [ ] README: real-world failure story at top, Mermaid sequence diagram, trade-offs section
- [ ] 60-second demo GIF: PII escalation → TTL expiry → retry → approve → 500s trip breaker → chain verifies

## 12. Scalability

Measured on a 2-core development box: ~260 proposals/s and ~520 audit events/s sustained.
The chain-head row lock (`SELECT FOR UPDATE` on `audit_chain_head`) is the throughput
ceiling — every audit write serializes through it. Planned levers: larger flush batches
(batch multiple events per lock acquisition), and hash_version 2 sharding (multiple chain
heads, one per shard). Neither is implemented in v0.1.

Run index (`src/runIndex`, docs/operations.md "The run index"): each instance holds the genuine
runs in working states in memory (21.5–23.3 MB per 100k measured), built at startup and kept current
by following the audit chain, its own committed changes and a row refresh
(`RUN_INDEX_REFRESH_MS`). Its cost grows with genuine working runs, not with junk rows.

Event reads (`src/db/byteBudget.ts`, docs/operations.md "Memory"): all event loads in flight in
one process share a 16 MiB byte budget, and every path verifies page by page and keeps only what
it needs, so junk events make it slower, never out of memory. The exception is the evidence
bundle (format v1), which holds every event between a run's first and last one. A streaming
format (v2) is required before any pilot, as its own step (docs/operations.md, "Open before any
pilot").

Runs lists report `unverified_hidden` (rows shown to be no genuine run), `unverified_hidden_exact`
and `unverified_unchecked` (rows not told apart yet). A genuine run is never counted as hidden.
