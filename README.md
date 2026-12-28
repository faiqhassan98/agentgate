# Pactra

Runtime execution control for tool-using AI agents: deterministic policy gates,
human approval bound to the exact payload, idempotent execution, and a
tamper-evident audit trail.

> Status: **Weekend 5 complete**. HTTP API, policy engine, auth, encrypted payload storage, audit chain, executor, read endpoints, Next.js approval UI, and verifiable approval receipts are done.

## Quick start

```bash
# 1. Start Postgres
#    postgres (port 5432) holds the dev database, agentgate.
#    postgres-test (port 5433) is a separate, throwaway server for the
#    integration tests; its data lives in memory and is gone when it stops.
docker compose up -d postgres postgres-test

# 2. Install dependencies
cd packages/gateway && npm ci

# 3. Copy and fill in the env file
#    Set DATABASE_URL, DATABASE_ADMIN_URL, AGENT_ID, AGENT_TOKEN,
#    APPROVER_ID, APPROVER_TOKEN, AUDIT_HMAC_KEYS + AUDIT_HMAC_ACTIVE_KEY_ID,
#    PAYLOAD_KEYS + PAYLOAD_ACTIVE_KEY_ID, REDACTION_HMAC_KEY.
#    For the local docker-compose setup:
#      DATABASE_ADMIN_URL=postgres://postgres:postgres@localhost:5432/agentgate
#      DATABASE_URL=postgres://agentgate_app:<your-chosen-password>@localhost:5432/agentgate
cp .env.example .env
# edit .env

# 4. Apply migrations and configure the agentgate_app role password
#    This applies all SQL migrations and then sets the agentgate_app login
#    password to match the password in DATABASE_URL (non-production only).
#    No separate ALTER ROLE step is needed.
npm run migrate

# 5. Run tests
npm test                    # unit + property-based tests (no DB)
cp -n .env.test.example .env.test   # TEST_DATABASE_URL for postgres-test (5433); -n keeps an existing file
npm run test:integration    # against postgres-test only — see the warning below

# 6. Build and start the gateway (uses DATABASE_URL — agentgate_app connection)
npm run build
npm start
```

## Local development

Running the full stack locally (gateway + UI) for manual smoke testing. Requires Node >= 22.9 and Docker.

**Terminal 1 — gateway**

```bash
# Start the dev Postgres (port 5432). On a fresh volume this creates the
# agentgate database automatically.
docker compose up -d postgres

cd packages/gateway
cp .env.example .env
# Edit .env:
#   DATABASE_ADMIN_URL=postgres://postgres:postgres@localhost:5432/agentgate
#   DATABASE_URL=postgres://agentgate_app:<pick-a-dev-password>@localhost:5432/agentgate
#   AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN
#   AUDIT_HMAC_KEYS + AUDIT_HMAC_ACTIVE_KEY_ID
#   PAYLOAD_KEYS + PAYLOAD_ACTIVE_KEY_ID
#   REDACTION_HMAC_KEY
# Leave EXECUTOR_ENABLED=false unless you have a GITHUB_TOKEN.
# Generate secrets: openssl rand -base64 32 | tr -d '='  (tokens/HMAC keys)
#                   openssl rand -hex 32                  (PAYLOAD_KEYS value)

npm ci
# Applies all migrations and sets the agentgate_app role password from DATABASE_URL.
# No separate ALTER ROLE step needed.
npm run migrate
npm run build
npm start         # listens on http://127.0.0.1:3000
```

**Terminal 2 — UI**

```bash
cd packages/ui
cp .env.example .env
# Edit .env: set GATEWAY_URL=http://localhost:3000, APPROVER_TOKEN (same value
#            as in gateway .env), SESSION_PASSWORD (openssl rand -base64 32),
#            APP_URL=http://localhost:3001 (the address you open the UI at).

npm ci
npm run dev       # listens on http://localhost:3001
```

Open `http://localhost:3001` and log in with the value you set for `APPROVER_TOKEN`.

> **APP_URL:** sign-in, sign-out, approve, reject and evidence export are refused unless the browser's `Origin` matches `APP_URL` (scheme, host and port; a trailing slash or capitals in the host don't matter). It is read when the UI starts, so after changing it restart the UI; no rebuild is needed. In production the UI won't start without it. The old name `NEXT_PUBLIC_APP_URL` is still accepted (now also read at startup) when `APP_URL` isn't set; prefer `APP_URL`.

> **Session lifetime:** a sign-in lasts 8 hours, enforced on the sealed cookie value itself, not only the cookie's expiry. **Upgrading an existing install:** rotate `SESSION_PASSWORD` once (`openssl rand -base64 32`) and restart the UI. Cookies sealed before the 8-hour limit carry a 14-day expiry, and only a new password makes the server reject them; everyone has to sign in again. After a session ends the UI stops polling, says so, and returns you to the page you were on after sign-in.

> **Login rate limit:** 10 wrong tokens within 5 minutes lock sign-in for 5 minutes. By default (`UI_TRUST_PROXY_HOPS=0`) the UI ignores `X-Forwarded-For`, which any client can set, so all attempts share one bucket. The trade-off: someone guessing tokens also locks the real approver out for those 5 minutes. If the UI runs behind reverse proxies you trust, set `UI_TRUST_PROXY_HOPS` to how many of them append to `X-Forwarded-For`; the address that many places from the right is used, giving each client its own bucket. Set it only when every request passes through those proxies, or clients can choose their own bucket.

> **Warning:** `npm run test:integration` drops and recreates the `public` schema and changes cluster-wide role passwords (`agentgate_app`), which would break a gateway running on the same Postgres server. So the tests use their own server and their own variable:
>
> - `docker compose up -d postgres-test` starts it on `127.0.0.1:5433`, data in memory.
> - The tests read only `TEST_DATABASE_URL`, never `DATABASE_URL`. Set it in the shell or in `packages/gateway/.env.test` (copy `.env.test.example`; only `TEST_DATABASE_URL` is read from that file).
> - Before dropping anything, every integration suite (also one run on its own) checks that the database name ends in `_test`, that it carries the comment `pactra:disposable-test-database` (set only by the postgres-test init script and the CI step), and that it isn't the database your `DATABASE_URL` or `DATABASE_ADMIN_URL` names. Otherwise it stops with an explanation. Never add that comment to a database you want to keep.

**Seed a pending run for smoke testing**

The default catalog (`packages/gateway/config/tools.json`) is deny-all: `get_issue` has no `resourceAllowlist` and `create_pull_request` / `close_issue` have `[]`, and both mean every call is blocked with `BLOCKED_RESOURCE_NOT_ALLOWED` before it reaches the queue. To try the approval flow locally, start the gateway with the demo catalog, which allowlists `demo-org/demo-repo` for all three tools:

```bash
cd packages/gateway
CATALOG_PATH="$PWD/config/tools.demo.json" npm start
```

Then seed a write, which always escalates to a human:

```bash
# Replace <AGENT_TOKEN> with the value from your gateway .env.
curl -s -X POST http://localhost:3000/actions \
  -H "Authorization: Bearer <AGENT_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"idempotency_key":"smoke-1","tool_name":"create_pull_request","payload":{"owner":"demo-org","repo":"demo-repo","title":"Smoke test","head":"feature","base":"main"}}' \
  | jq .
```

It returns `202` with `status: "pending_approval"` and appears in the pending queue in the UI within 5 seconds (SWR poll interval).

- `get_issue` is a read: against `demo-org/demo-repo` it is auto-allowed and goes straight to `executing`, so it never appears in the queue.
- With `EXECUTOR_ENABLED=false`, an approved run stays `approved`; nothing is sent to GitHub.
- `demo-org/demo-repo` isn't a real repo to write to, so with the executor on, approving that run ends as `failed` with a GitHub error; use your own test repo to see it succeed.
- To use your own repo, copy the catalog, add it to `resourceAllowlist` (exact match, e.g. `"your-org/your-repo"`), and point `CATALOG_PATH` at the copy. Don't commit personal repos to `config/tools.json`.

**Optional: set up the `verifier_dev` login for `verify-chain` CLI testing**

Only needed if you want to run the `verify-chain` or `export-head` CLIs locally using the read-only verifier role. Run this *after* `npm run migrate`:

```bash
psql postgres://postgres:postgres@localhost:5432/agentgate -f scripts/init-dev.sql
```

This creates a `verifier_dev` login (password: `verifier_dev_password`) that is a member of the `agentgate_verifier` role created by migration 016. It is dev-only and must not be used in production.

## Tool catalog and resource allowlists

The gateway loads a JSON tool catalog (`packages/gateway/config/tools.json` or `$CATALOG_PATH`).
Each tool entry can restrict which resource values an agent may target via `resourceAllowlist`.

**`resourceAllowlist` uses exact-match, not prefix-match.**
When a payload field value is checked against `resourceAllowlist`, the check is:
```
allowlist.includes(resolvedResourceKey)
```
Entries are exact strings. A payload value of `"my-org/my-repo/subdir"` is **not** allowed by an
entry of `"my-org/my-repo"` — the two strings are different. Use the exact value the agent will send.

A demo catalog (`packages/gateway/config/tools.demo.json`) shows the three GitHub tools with
allowlists set to `["demo-org/demo-repo"]`. Copy and edit it to restrict your own deployment.

## What is in place

| Area | Guarantee | Where |
|---|---|---|
| State machine | Pure transitions, terminal states final, no self-approval, TTL + payload-hash binding | `src/state-machine/machine.ts` |
| Concurrency | Every transition is a compare-and-set on `current_state` | `src/state-machine/repository.ts` |
| Approval queue | `pending_approval` row deleted in the same transaction that resolves it | `repository.ts` |
| Audit log | `UPDATE`/`DELETE`/`TRUNCATE` blocked by triggers; gateway role is INSERT-only | `migrations/001_init.sql` |
| Hash chain | HMAC-SHA256 (key outside DB), canonical JSON, appends serialised on `audit_chain_head` row lock, gap-free `seq_no` | `src/audit/` |
| Payload hashing | Canonical JSON (sorted keys), depth ≤ 20, size ≤ 256 KB | `src/audit/canonical.ts` |
| Reason codes | One enum shared by API, audit metadata, UI and tests | `src/errors/codes.ts` |

## Tests

- **Unit**: transitions, canonicalisation, chain tamper detection (altered row, deleted row, wrong key).
- **Property-based** (fast-check, 5,000 random event sequences): terminal states never move; `executing`
  is reached only through a deterministic allow or a non-self approval with a matching hash; a run executes at most once.
- **Integration**: 100 concurrent appends → one valid chain; rollback leaves no gap; triggers refuse
  mutation even for the admin role; concurrent approve/reject → exactly one wins.

## Audit chain verification

The audit chain can be verified offline without a privileged DB connection.
Two CLI commands are provided (run `npm run build` first):

```bash
# Export the current chain head (signed JSON) for external storage
DATABASE_URL_VERIFIER=<verifier-url> \
AUDIT_HMAC_KEYS=k1:<key> \
AUDIT_HMAC_ACTIVE_KEY_ID=k1 \
  node dist/cli/export-head.js --out /path/to/head.json

# Verify the full chain against the exported head
DATABASE_URL_VERIFIER=<verifier-url> \
AUDIT_HMAC_KEYS=k1:<key> \
AUDIT_HMAC_ACTIVE_KEY_ID=k1 \
  node dist/cli/verify-chain.js --head /path/to/head.json

# Or via npm scripts (DATABASE_URL_VERIFIER must be in the environment):
npm run verify-chain -- --head /path/to/head.json
npm run export-head -- --out /path/to/head.json
```

Both CLIs use `DATABASE_URL_VERIFIER` (the `agentgate_verifier` read-only role, created by migration 016).
That role has SELECT-only grants; it cannot see `payload_encrypted`, `payload_key_id`, or the stored tool output (`result_encrypted`, `result_key_id`).
Full gateway access (`DATABASE_URL`) is not required for either operation.

**Exit codes (verify-chain)**: 0 = chain valid, 1 = verification failed (JSON on stdout), 2 = config/connect error, 3 = could not complete after connecting.
**Exit codes (export-head)**: 0 = exported successfully, 2 = config/connect/usage error, 3 = could not complete after connecting.

> **Security note**: the host running verify/export holds `AUDIT_HMAC_KEYS`, which can forge a
> chain. Store exported head files off the database host (CI artifact, cold storage) so a DB
> compromise alone is not sufficient to cover tampering.

Tail truncation **without a head file** is not detectable — a prefix of the chain is itself valid.
With an exported head, truncation is caught when the event at `exported.seq_no` is missing from DB.

## Agent API

### Run result

```
GET /actions/:correlationId/result     (agent token)
```

Returns the outcome of a run to the agent that proposed it. Only the proposing agent can read it:
any other agent token gets `404 NOT_FOUND` (same as an unknown id), and a non-agent token gets `403`.

| Field | Present when |
|---|---|
| `state` | Always. The run's current state; may be non-terminal (e.g. `pending_approval`), so poll until terminal. |
| `reason_code` | The run's latest state transition carries a reason code (e.g. `BLOCKED_*`, `REJECTED_BY_APPROVER`, `PAYLOAD_HASH_MISMATCH`). |
| `rejection_note` | The run was rejected and the approver left a note. |
| `receipt` | A signed receipt exists (`{ receipt, signature }`, see below). Requires receipt signing to be enabled; written just after approve/reject, so it can briefly lag the state. |
| `output` | `state` is `executed` and the tool output is still stored. The connector's response, unredacted. |
| `output_unavailable` | `state` is `executed` but there is no `output`: `expired` (past the retention window), `too_large` (over 256 KB canonical JSON, never stored), or `not_stored` (any other reason, e.g. the output could not be encrypted, or the run predates output storage). |
| `failure` | The connector call failed: `{ status_code?, message }`. `status_code` is GitHub's HTTP status (absent for timeouts and network errors); `message` is GitHub's error message with control characters removed, cut to 300 characters. |

The response is sent with `Cache-Control: no-store`.

**Stored output.** On success the executor encrypts the tool output (AES-256-GCM, active `PAYLOAD_KEYS` key, bound to the run, agent and tool) and keeps it for `RESULT_RETENTION_HOURS` (default 24). Once that time passes the endpoint stops returning it at once, and the sweeper then deletes the ciphertext. Storing the output never decides the run's outcome: if it can't be stored, the run is still `executed` and the agent sees `not_stored`. The audit log and evidence exports keep only the redacted copy in `execution_result`, as before. The `failure` status code is also recorded in the audit event (`metadata.status_code`); the message is not.

### Execution outcomes

| Connector result | `read` tool | `write` / `destructive` tool |
|---|---|---|
| Success | `executed` | `executed` |
| 4xx | `failed`, `EXECUTION_FAILED` | `failed`, `EXECUTION_FAILED` |
| 5xx, timeout, network error | `failed`, `EXECUTION_FAILED` | `outcome_unknown`, `EXECUTION_OUTCOME_UNKNOWN` |

A side-effecting call that timed out or got a 5xx may still have taken effect, so it is never reported as a clean failure: check the target before retrying. 5xx, timeouts and network errors count toward the tool's circuit breaker; 4xx does not.

A run left in `executing` that the executor never claimed (no call was made) is marked `failed` with `NOT_EXECUTED` once it is older than `EXECUTING_STALE_SECONDS`. A claimed run that stays in `executing` that long becomes `outcome_unknown`.

### Tool catalog for agents

`GET /catalog` with an agent token returns `{ "tools": [{ "name", "action_class", "schema" }] }`, enough to build valid payloads. The approver response adds `catalog_version`, `risk_tier` and `blocked_no_allowlist`: `true` when the tool has a `resourceKey` or `resourceField` but its `resourceAllowlist` is missing or empty, so every call to it is blocked (`BLOCKED_RESOURCE_NOT_ALLOWED`). The allowlist itself is never sent.

### Rejection note

`POST /approval/:id/reject` (approver token) accepts an optional body `{ "rejection_note": "..." }`.

- Trimmed. Empty or whitespace-only is treated as no note; the body itself may be omitted.
- Max 500 characters after trimming.
- `400 INVALID_FIELD` (`field: "rejection_note"`) if it is not a string, is too long, or contains a NUL byte or invalid Unicode. The run is not rejected.
- Stored permanently in the `rejected` audit event's metadata. It is visible in `GET /audit` and in evidence exports, and is not part of the signed receipt. Don't put personal data in it.
- Slack rejections carry no note.

## Policy limits

All counts are per actor and use database time.

| Limit | Value | Applies to | Effect |
|---|---|---|---|
| Pre-check flood guard (`PRE_CHECK_CAP`) | > 1000 runs / 10 min | all classes | `429 RATE_LIMITED`, nothing written |
| Grind cap (`GRIND_CAP`) | > 50 runs / 10 min | write, destructive (reads are not counted) | block `BLOCKED_IDEMPOTENCY_GRIND` |
| Escalation cap (`ESCALATION_CAP`) | ≥ 10 escalations / 5 min | all classes | block `BLOCKED_ESCALATION_CAP` |
| Read rate cap (`READ_RATE_CAP`) | > 200 / min / tool | read | escalate `ESCALATED_RATE_CAP` |

There is no separate write or destructive rate cap: those classes always escalate to a human, so the escalation cap is what bounds them.

## Slack approvals

Write actions get Approve and Reject buttons. Destructive actions get no Approve button: the card links to the UI (`PUBLIC_UI_URL`) where the typed confirmation is required, or, if `PUBLIC_UI_URL` is unset, says they can only be approved in the UI. The Slack endpoint also refuses an approve for a destructive run, whatever the message contains. Rejecting from Slack still works.

## Verifiable approval receipts

Each approved or rejected run produces a signed receipt stored in `approval_receipts`. Receipts use Ed25519 asymmetric signatures so they can be verified by any third party holding only the public key — no DB access or shared secret is required.

### Enabling receipt signing

Generate a keypair:

```bash
node packages/gateway/scripts/generate-receipt-key.js
```

The script prints the private key (as `RECEIPT_SIGNING_KEYS`) and the public key PEM. Add to the gateway's environment:

```bash
RECEIPT_SIGNING_KEYS=k1:<base64url-encoded-pkcs8-der>
RECEIPT_SIGNING_ACTIVE_KEY_ID=k1
```

When these vars are absent, receipts are silently skipped (the approval flow is unaffected).

### Fetching a receipt

```
GET /approval/:correlationId/receipt     (agent or approver token)
```

Returns `{ receipt: { v, correlation_id, tool_name, decision, approver_id, ... }, signature }`.

Public keys are also available without authentication at:

```
GET /receipt-keys
```

### Offline verification

```bash
# Build first: npm run build
npm run verify-receipt -- --receipt /path/to/receipt.json --public-key /path/to/key.pem
```

**Exit codes**: 0 = valid, 1 = invalid/tampered, 2 = usage/file error.

The verifier reads no database and needs no credentials — only the receipt JSON and the public key file (PEM or base64url DER).

### Key rotation

Never delete old entries from `RECEIPT_SIGNING_KEYS`. To rotate, generate a new keypair, append `newId:<private>` to `RECEIPT_SIGNING_KEYS`, and change `RECEIPT_SIGNING_ACTIVE_KEY_ID=newId`. Old receipts remain verifiable using the old public key served by `GET /receipt-keys`.

### Receipt write failures

If the DB insert or signing step fails after a successful approve/reject, the approval is **not** rolled back. The failure is logged and recorded as a `receipt_write_failed` audit event in the tamper-evident chain.

## Auditor Button — evidence packs

An evidence pack bundles everything needed for offline verification of a completed run: the run record, its full audit-event chain slice, and the per-run approval receipt (if one exists). It is exported as a single JSON file and verified entirely offline — no database, no credentials.

### Exporting evidence

```
GET /actions/:correlationId/evidence     (approver token required)
GET /agents/:agentId/evidence?from=&to=  (approver token; ISO-8601 timestamps; max 30 days / 500 runs)
```

Returns an `EvidenceBundle` JSON object. Save it to disk for archival or offline verification.

### Offline verification

```bash
# Build first: npm run build
npm run verify-evidence -- bundle.json --key-file /path/to/pubkeys.pem
```

**Exit codes**: 0 = all checks passed, 1 = verification failed (JSON on stdout with reason code), 2 = usage/parse error.

Verification runs in two layers:

1. **Bundle-level Ed25519 signature** (checked first) — a bundle with no signature fails with `BUNDLE_UNSIGNED`, whatever keys are given, unless `--allow-unsigned` is set. The signature covers every field in every run including `action_class`, `actor_id`, `risk_tier`, `current_state`, `execution_result`, `approved_by`, the run-level `payload_hash`, and the full `audit_events` array. Any field rewritten after export is caught here with reason `BUNDLE_SIG_INVALID`.
2. **Per-run checks** — audit-chain link consistency (`CHAIN_GAP`, `CHAIN_BREAK`) and, when a receipt is present, its Ed25519 signature and field cross-checks (`SIG_INVALID`, `RECEIPT_MISMATCH_*`).

**Reason codes**: `BUNDLE_UNSIGNED`, `BUNDLE_SIG_INVALID`, `BUNDLE_VERSION`, `BUNDLE_SCHEMA`, `NO_TRUSTED_KEY`, `SIG_KEY_NOT_FOUND`, `CHAIN_GAP`, `CHAIN_BREAK`, `SIG_INVALID`, `RECEIPT_MISMATCH_CORRELATION_ID`, `RECEIPT_MISMATCH_TOOL_NAME`, `RECEIPT_MISMATCH_CATALOG_VERSION`, `RECEIPT_MISMATCH_PAYLOAD_HASH`.

### Key flags

| Flag | Behaviour |
|------|-----------|
| `--key-file <path>` | PEM file of independently obtained trusted public keys. Each key may be preceded by `# key_id: <id>`. Takes precedence over embedded keys. |
| `--trust-embedded-keys` | Use `bundle.embedded_keys` from the bundle itself. Prints a mandatory warning. Use only for quick local inspection, never as compliance or dispute proof. |
| `--allow-unsigned` | Check a bundle that has no signature (exported by a gateway with no receipt signing key). Prints a mandatory warning and reports `"signed": false` in the result. Has no effect on signed bundles. |

A passing result reports whether the bundle was signed: `{"ok":true,"signed":true,"runs":1,"bundle_kind":"single_run"}`.

Without either flag, any signed bundle fails with `NO_TRUSTED_KEY` — including `blocked` runs that carry no per-run receipt.

> **Important — unsigned deployments have no tamper protection.** When `RECEIPT_SIGNING_KEYS` is not configured, `bundle.key_id` and `bundle.signature` are `null` on every exported bundle. `verify-evidence` rejects such a bundle with `BUNDLE_UNSIGNED` — also when a key file is given, so deleting `signature` from a signed bundle doesn't turn it into a passing one. With `--allow-unsigned` only the internal chain-link self-consistency check runs (plus receipt checks when a key is given), which an attacker who controls the exported file can trivially satisfy without the HMAC key. Treat unsigned bundles as informational only, never as compliance or dispute evidence.

> **Confidentiality:** Evidence bundles contain the full `execution_result` and audit event `meta` for every run, with no redaction. These fields can include raw API responses, tool outputs, and policy metadata. Treat exported bundles as confidential internal records and restrict access accordingly.

> **Non-terminal runs in agent-range exports:** The `GET /agents/:agentId/evidence` endpoint includes every run created by the agent in the requested time window, including runs that have not yet reached a terminal state. Non-terminal runs are point-in-time snapshots and do not constitute a final record — re-export after the run completes to get the full chain.

> **Timestamps:** `bundle.exported_at` reflects the server wall-clock when the HTTP response was produced. It is intentionally not anchored to a database event. The per-event `created_at` timestamps in `audit_events` are authoritative DB timestamps.

## Multi-approver quorum for tier-3 actions

Set `TIER3_APPROVAL_QUORUM` to require multiple distinct approvers before a tier-3 action is approved.

```bash
TIER3_APPROVAL_QUORUM=2  # require 2 distinct approvers (default: 1)
```

**Behaviour:**

- Each POST `/approval/:id/approve` from a new approver records a vote and returns HTTP 202 with `{ status: "vote_recorded", votes_so_far: N, quorum_threshold: T }` until the threshold is met.
- The final vote that reaches the threshold returns HTTP 200 `{ status: "approved" }`.
- A single rejection immediately vetoes the run regardless of votes already cast.
- Duplicate votes from the same approver return HTTP 409 `DUPLICATE_VOTE`.
- Self-approval is still forbidden: an approver cannot vote on their own run.
- `TIER3_APPROVAL_QUORUM=1` (the default) leaves the existing single-approver path unchanged.
- **Env mode has exactly one approver identity**, so `TIER3_APPROVAL_QUORUM > 1` is incompatible with `IDENTITY_TABLE_MODE=env` and throws at boot. Set `IDENTITY_TABLE_MODE=db` to use quorum with multiple approver identities.

**Evidence and receipts:**

Approved quorum runs include `approver_ids` (all voters) and `quorum_threshold` in the receipt, and a `quorum_votes` array in each evidence run. `verify-evidence` checks that `approver_ids.length >= quorum_threshold` for approved receipts.

**GET `/approval/:id`** includes `quorum_threshold` and `votes_so_far` for agents polling their run status.

## Known limits (so far)

- A DB superuser can still drop the triggers. The HMAC key makes that rewrite *detectable*;
  exporting the chain head externally (done in Weekend 2) makes it *provable*.
- Policy rules, connectors, and the Next.js UI land in Weekends 3–4.

## Limitations to understand before deploying

### Single shared approver identity

v0.1 ships one static approver identity (`APPROVER_ID` / `APPROVER_TOKEN`).
Any approval or rejection is recorded as that single ID in the audit log —
individual human approvers are indistinguishable. If you need per-human
accountability, see ADR 009 for the planned `IdentityProvider` extension.

**Consequence for UI builders:** the approver token is a bearer secret that
grants approval power. Your UI must keep it on the server side and never
expose it to the browser or end-user. Treat it like a database password.

### Server binding (HOST and PORT)

The server binds to `HOST` (default `127.0.0.1`) and `PORT` (default `3000`).
The loopback default means the port is not exposed on the network — appropriate
for local development. In Docker or any environment where you need external
access, set `HOST=0.0.0.0` (or a specific interface address) in your `.env`.

### Run behind TLS

Pactra speaks plain HTTP. Tokens, payloads and approval decisions must
travel over HTTPS. Run behind a TLS-terminating reverse proxy (nginx, Caddy,
a load balancer) in any environment beyond localhost.

### Stateless replicas, per-process throttles

Pactra is stateless: multiple replicas can run in parallel, all sharing one
Postgres instance. DB-level caps (read rate cap, escalation cap, grind cap, pre-check) are
enforced globally by that shared database. The in-process token bucket and
in-flight counter (`createActorThrottle`) are **per-process** — an actor spread
across two replicas gets two independent buckets. For strict per-actor burst
control across replicas, run a single gateway process or move the token bucket
into Postgres.

## Trade-offs

| Trade-off | Decision in v0.1 | Rationale |
|---|---|---|
| `POST /actions` throughput | Audit chain serialised globally during the flush critical section | `SELECT FOR UPDATE` on `audit_chain_head` guarantees a gap-free, tamper-evident `seq_no` across all actors. With sharding as a future `hash_version 2`, each shard would get its own lock row, trading global ordering for horizontal scale. |
| Database names | Dev: `agentgate` on `postgres` (5432); integration tests: `agentgate_test` on `postgres-test` (5433) | Integration tests `DROP` and recreate the `public` schema and change role passwords, so they run on a separate server, read only `TEST_DATABASE_URL`, and refuse any database not marked as a throwaway test database. |

## License

Copyright © 2026 faiqhassan98. All rights reserved.

This repository is shared for portfolio and evaluation purposes. Viewing the source is permitted; no reuse, modification, or redistribution of any part of this code is allowed without explicit written permission from the author.
