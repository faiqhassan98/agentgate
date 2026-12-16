# agentgate — Threat Model (v0.1)

## System Overview

agentgate is an MCP action and approval gateway that sits between tool-using AI agents and the resources those tools access. It enforces deterministic policy gates, requires human approval for sensitive operations, and maintains a tamper-evident audit trail.

```
Agent ──POST /actions──▶ [agentgate] ──(approved)──▶ Tool execution
Approver ──POST /approvals──▶ [agentgate]
                                   │
                              PostgreSQL
                              (audit_events, action_runs)
```

## Trust Boundary

| Actor | Trust Level | Credentials |
|-------|-------------|-------------|
| AI agent | Low — sends proposed tool calls | Bearer token (HMAC-peppered) |
| Human approver | Medium — reviews and approves | Bearer token (HMAC-peppered) |
| agentgate process | High | Env/file-mounted secrets |
| PostgreSQL | High (same host) | TLS required in production |
| DB superuser | Untrusted for audit integrity | Detectable via HMAC chain |

## Assets

| Asset | Protection |
|-------|------------|
| Agent/approver tokens | Stored as HMAC-SHA-256 digests; timing-safe comparison |
| Action payloads | AES-256-GCM encrypted at rest; key rotatable |
| Audit chain | HMAC-SHA-256 chained; `seq_no` gap = tampering |
| PII in payloads | HMAC-SHA-256 redaction before logging |
| Approval decisions | Bound to exact payload via `binding_hash` |

## Threats and Mitigations

### T1: Stale / modified approval

**Threat:** Approver approves a payload, then the agent submits a different payload referencing the same approval.

**Mitigation:** `binding_hash = sha256(canonicalize({ v:1, catalog_version, payload, tool_name }))`. Execution reads `payload_encrypted` from the DB and re-checks the hash. A mismatch → `failed` state. The agent-submitted payload is never used for execution.

### T2: Self-approval

**Threat:** An agent approves its own action request to bypass the human review gate.

**Mitigation:** `approved_by <> actor_id` enforced in the state machine and as a DB CHECK constraint. Attempting self-approval returns `SELF_APPROVAL_FORBIDDEN` and leaves the run in `pending_approval`.

### T3: Credential confusion / role escalation

**Threat:** An agent credential hits the approval endpoint, or an approver submits new actions.

**Mitigation:** Agent tokens are bound to `role = agent`; approver tokens to `role = approver`. Route middleware rejects the wrong role before the handler runs.

### T4: Duplicate side-effects on retry

**Threat:** A network retry causes the same tool call to execute twice.

**Mitigation:** Idempotency keys + compare-and-set on `current_state`. A duplicate with the same `idempotency_key` + same payload hash returns the existing run's state without re-executing.

### T5: Audit log tampering

**Threat:** A compromised DB user deletes or modifies audit events to hide activity.

**Mitigation:** `audit_events` is append-only: PostgreSQL triggers block UPDATE/DELETE/TRUNCATE at the DB level. `gateway_role` is INSERT-only by grant. HMAC chain (key outside DB) makes tampering detectable even by a DB superuser. `verify-chain` CLI checks the chain offline.

### T6: Secret leakage via audit logs / responses

**Threat:** Tokens, keys, or PII appear in audit events or HTTP responses.

**Mitigation:** HMAC-SHA-256 redaction applied recursively to all logged fields before the audit event is written. Tokens are never logged; only their digests are stored.

### T7: Catalog version drift

**Threat:** An approver approves a tool call against catalog version N; the catalog is updated to N+1 before execution, changing the tool's semantics.

**Mitigation:** `binding_hash` includes `catalog_version`. If the active catalog version differs from the run's `catalog_version` at the time of execution, the run → `failed` with `CATALOG_CHANGED`.

### T8: Runaway agent (rate / circuit-breaker exhaustion)

**Threat:** A malfunctioning or compromised agent floods the gateway with requests.

**Mitigation:** Per-agent rate caps and circuit breakers. Violations → `blocked` state with `RATE_CAP_EXCEEDED` or `CIRCUIT_OPEN` reason. All blocking is audited.

### T9: Regex DoS on user-controlled input

**Threat:** A crafted `idempotency_key`, tool name, or resource path triggers catastrophic backtracking.

**Mitigation:** No unbounded regex quantifiers on user-controlled input. String `includes()` checks gate regex execution. `resourceAllowlist` segments validated with a bounded character-class regex (`^(?!\.\.?$)[A-Za-z0-9._-]+$`) at boot, not per-request.

### T10: Path traversal via resource allowlist entries

**Threat:** A catalog entry like `../../etc/passwd` escapes the intended resource boundary.

**Mitigation:** Each `resourceAllowlist` path segment is validated at boot against `^(?!\.\.?$)[A-Za-z0-9._-]+$`. `.` and `..` segments are rejected; the server refuses to start with an invalid catalog.

### T11: Placeholder secrets in production

**Threat:** A deployment accidentally uses `.env.example` values, exposing a known token.

**Mitigation:** `loadConfig()` checks all 6 secret env vars in `NODE_ENV=production`. Any value matching its known placeholder (e.g., `change-me-*` prefix, all-zero PAYLOAD_KEY) causes the process to exit at startup.

## Out of Scope (v0.1)

- Prompt injection / tool-output injection: results returned to the agent are untrusted; agentgate does not sanitize them.
- Semantic intent verification: agentgate validates payload schema shape, not meaning.
- Multi-tenant RBAC / IAM: single agent + single approver pair per deployment.
- Legal GDPR compliance: `audit_events` is never deleted; pseudonymise `actor_id` for erasure requirements.
- Compromised DB superuser prevention: detectable via HMAC chain, not preventable at the application layer.
