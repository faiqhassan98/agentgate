# Pactra

Runtime execution control for tool-using AI agents: deterministic policy gates,
human approval bound to the exact payload, idempotent execution, and a
tamper-evident audit trail.

> Status: pre-release, not yet ready for production use.

Read [Known limits](#known-limits) before you run it anywhere that matters, and
[Before turning on the executor](#before-turning-on-the-executor) before it calls GitHub.

## Requirements

- **Node.js 22.9 or newer** for both packages (`packages/gateway/package.json` requires
  `>=22.9`; the scripts use `node --env-file-if-exists`). With nvm, run `nvm install` in the
  repo root: `.nvmrc` selects the latest Node 22.
- **Docker** with Compose v2, for the two PostgreSQL 16 servers.
- Optional: `jq` (pretty-prints the example responses) and `psql` (only for the optional
  verifier login; a `docker compose exec` alternative is shown).

## Setup

All commands start from the repo root unless they `cd` somewhere.

### 1. Start the two databases

```bash
docker compose up -d postgres postgres-test
```

| Service | Address | Holds | Data |
|---|---|---|---|
| `postgres` | `127.0.0.1:5432` | `agentgate`, the dev database the gateway uses | Anonymous Docker volume: kept across `stop`/`start` and restarts, but `docker compose down` discards it |
| `postgres-test` | `127.0.0.1:5433` | `agentgate_test`, used only by the integration tests | In memory, gone when the container stops |

Both use the user `postgres` with password `postgres`. They listen on localhost only; don't
expose them. After `docker compose down` the next `up` starts with an empty `agentgate`
database: run `npm run migrate` again (and recreate identities in database mode).

### 2. Configure the gateway

```bash
cd packages/gateway
npm ci
cp -n .env.example .env   # -n never replaces an existing .env
```

If `.env` already exists it is kept: don't replace it; compare it with `.env.example` and
add only what's missing. **Never regenerate keys on an install that has data:** without the
old `PAYLOAD_KEYS` stored payloads can't be decrypted, without the old `AUDIT_HMAC_KEYS`
the audit chain can't be verified, and changing `TOKEN_HMAC_PEPPER` (database identity mode)
stops every agent and approver token from working until each is rotated and committed
([ADR 009](docs/adr/009-per-human-approver-identity.md)).

Edit `packages/gateway/.env`. Every line not marked optional must be filled:

```bash
DATABASE_ADMIN_URL=postgres://postgres:postgres@localhost:5432/agentgate
DATABASE_URL=postgres://agentgate_app:<pick-a-password>@localhost:5432/agentgate
AGENT_ID=agent-01
AGENT_TOKEN=<openssl rand -base64 32 | tr -d '='>
APPROVER_ID=approver-01
APPROVER_TOKEN=<another: openssl rand -base64 32 | tr -d '='>
AUDIT_HMAC_KEYS=k1:<openssl rand -base64 32 | tr -d '='>
AUDIT_HMAC_ACTIVE_KEY_ID=k1
PAYLOAD_KEYS=k1:<openssl rand -hex 32>
PAYLOAD_ACTIVE_KEY_ID=k1
REDACTION_HMAC_KEY=<another: openssl rand -base64 32 | tr -d '='>
EXECUTOR_ENABLED=false
```

- Pick an `agentgate_app` password made of letters and digits, so it needs no escaping in the URL.
- Every token and key must be a different value. The two tokens and the HMAC keys need at
  least 32 characters.
- Keep `EXECUTOR_ENABLED=false` (the copied file already has it). The default is `true`,
  which needs a `GITHUB_TOKEN` and makes the gateway call GitHub; see
  [Before turning on the executor](#before-turning-on-the-executor).
- Optional: `PORT` (default `3000`), `HOST` (default `127.0.0.1`), `CATALOG_PATH` (next step),
  `LOG_LEVEL` (default `info`). Logs are JSON lines on stdout. For what they contain and never
  contain, and the clean-up needed after upgrading from an earlier version, see
  [Logging](docs/operations.md#logging).

### 3. Migrate, build and start

```bash
npm run migrate   # applies migrations/ and sets the agentgate_app password from DATABASE_URL
npm run build
npm start         # http://127.0.0.1:3000
curl -s http://127.0.0.1:3000/ready   # {"ok":true}
```

`npm run migrate` uses `DATABASE_ADMIN_URL`. Outside production (`NODE_ENV` not
`production`) it also sets the `agentgate_app` login password to the one in `DATABASE_URL`,
so no separate `ALTER ROLE` is needed. It also registers the audit key ids in
`AUDIT_HMAC_KEYS` (ids only, never the keys) in `audit_key_registry`; the gateway refuses to
start if its active id isn't registered or a registered id is missing from its ring. To change
the registry later, use `npm run register-audit-keys` (see "Rotating the audit key" in
`docs/operations.md`). `npm start` uses only `DATABASE_URL`.

### 4. Choose a tool catalog

Without `CATALOG_PATH` the gateway loads `packages/gateway/config/tools.json` (resolved from
the built files, so it doesn't depend on the directory you start in). In that catalog
**every call is blocked**: `get_issue` has no `resourceAllowlist`, and `create_pull_request`
and `close_issue` have an empty one. Any call is refused with
`BLOCKED_RESOURCE_NOT_ALLOWED` before it reaches the queue; the gateway logs a warning at
start, the Queue shows a banner, and System health marks each tool "Every call blocked".

To allow calls, make your own copy **outside the repo** (so it is never committed) and list
the repositories, then point `CATALOG_PATH` at it:

```bash
mkdir -p ~/pactra
cp -n config/tools.demo.json ~/pactra/tools.json   # -n keeps an existing copy
# In ~/pactra/tools.json, set each tool's "resourceAllowlist" to the exact
# "owner/repo" strings agents may use, e.g. ["your-org/your-test-repo"].
```

Pass it on the command line for one run:

```bash
CATALOG_PATH="$HOME/pactra/tools.json" npm start
```

or put it in `packages/gateway/.env` to keep it (use an absolute path; a relative one is
resolved from the directory `npm start` runs in):

```bash
CATALOG_PATH=/home/you/pactra/tools.json
```

A value set in the shell wins over the one in `.env`. The `path` field of the
`tool catalog loaded` log line shows which file was used. `config/tools.demo.json`
allowlists `demo-org/demo-repo` for all three tools, which is enough to try the approval
flow without GitHub. Entries are exact matches; see
[Tool catalog and resource allowlists](#tool-catalog-and-resource-allowlists).

### 5. Start the UI

In a second terminal:

```bash
cd packages/ui
npm ci
cp -n .env.example .env   # -n never replaces an existing .env
```

If `.env` already exists it is kept: don't replace it; compare it with `.env.example` and
add only what's missing.

Edit `packages/ui/.env`:

```bash
GATEWAY_URL=http://localhost:3000
APPROVER_TOKEN=<the same value as APPROVER_TOKEN in packages/gateway/.env>
SESSION_PASSWORD=<openssl rand -base64 32>
APP_URL=http://localhost:3001
```

```bash
npm run dev       # http://localhost:3001
```

Open `http://localhost:3001` (the exact address in `APP_URL`) and sign in with the approver
token. For a production build: `npm run build && npm start` (also port 3001).

> **APP_URL:** sign-in, sign-out, approve, reject and evidence export are refused unless the browser's `Origin` matches `APP_URL` (scheme, host and port; a trailing slash or capitals in the host don't matter). Opening the UI at `http://127.0.0.1:3001` while `APP_URL` says `localhost` is a different origin and is refused. It is read when the UI starts, so after changing it restart the UI; no rebuild is needed. In production the UI won't start without it. The old name `NEXT_PUBLIC_APP_URL` is still accepted (now also read at startup) when `APP_URL` isn't set; prefer `APP_URL`.

> **Session lifetime:** a sign-in lasts 8 hours, enforced on the sealed cookie value itself, not only the cookie's expiry. **Upgrading an existing install:** rotate `SESSION_PASSWORD` once (`openssl rand -base64 32`) and restart the UI. Cookies sealed before the 8-hour limit carry a 14-day expiry, and only a new password makes the server reject them; everyone has to sign in again. After a session ends the UI stops polling, says so, and returns you to the page you were on after sign-in.

> **Login rate limit:** 10 wrong tokens within 5 minutes lock sign-in for 5 minutes. By default (`UI_TRUST_PROXY_HOPS=0`) the UI ignores `X-Forwarded-For`, which any client can set, so all attempts share one bucket. The trade-off: someone guessing tokens also locks the real approver out for those 5 minutes. If the UI runs behind reverse proxies you trust, set `UI_TRUST_PROXY_HOPS` to how many of them append to `X-Forwarded-For`; the address that many places from the right is used, giving each client its own bucket. Set it only when every request passes through those proxies, or clients can choose their own bucket.

### 6. Try the approval flow

Start the gateway with the demo catalog (or your own copy):

```bash
cd packages/gateway
CATALOG_PATH="$PWD/config/tools.demo.json" npm start
```

Seed a write, which always escalates to a human:

```bash
# Replace <AGENT_TOKEN> with the value from packages/gateway/.env.
curl -s -X POST http://localhost:3000/actions \
  -H "Authorization: Bearer <AGENT_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"idempotency_key":"smoke-1","tool_name":"create_pull_request","payload":{"owner":"demo-org","repo":"demo-repo","title":"Smoke test","head":"feature","base":"main"}}' \
  | jq .
```

It returns `status: "pending_approval"` and appears in the UI's queue within 5 seconds. With
the default catalog the same request returns `status: "blocked"` with
`reason: "BLOCKED_RESOURCE_NOT_ALLOWED"`.

- `get_issue` is a read: against an allowlisted repo it is allowed without a human and goes
  straight to `executing`, so it never appears in the queue.
- With `EXECUTOR_ENABLED=false`, an approved run stays `approved`; nothing is sent to GitHub.
  It will still run later if you turn the executor on against the same database; see
  [Before turning on the executor](#before-turning-on-the-executor).
- `demo-org/demo-repo` isn't a real repo, so with the executor on, approving that run ends as
  `failed` with a GitHub error.

### 7. Run the tests

```bash
cd packages/gateway
npm test                              # unit + property tests, no database
npm run build                         # the integration tests refuse a missing or stale build
cp -n .env.test.example .env.test     # TEST_DATABASE_URL for postgres-test; -n keeps an existing file
npm run test:integration              # against postgres-test only, see the warning below

cd ../ui
npm test                              # UI tests, no database or gateway
```

`.env.test.example` holds `TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5433/agentgate_test`.
You can set `TEST_DATABASE_URL` in the shell instead; only that variable is read from `.env.test`.

> **Warning:** `npm run test:integration` drops and recreates the `public` schema and changes cluster-wide role passwords (`agentgate_app`), which would break a gateway running on the same Postgres server. So the tests use their own server and their own variable:
>
> - `docker compose up -d postgres-test` starts it on `127.0.0.1:5433`, data in memory.
> - The tests read only `TEST_DATABASE_URL`, never `DATABASE_URL`. Set it in the shell or in `packages/gateway/.env.test` (copy `.env.test.example`; only `TEST_DATABASE_URL` is read from that file).
> - Before dropping anything, every integration suite (also one run on its own) checks that the database name ends in `_test`, that it carries the comment `pactra:disposable-test-database` (set only by the postgres-test init script and the CI step), and that it isn't the database your `DATABASE_URL` or `DATABASE_ADMIN_URL` names. Otherwise it stops with an explanation. Never add that comment to a database you want to keep.

### Optional: a read-only login for `verify-chain`

Only needed to run the `verify-chain` or `export-head` CLIs locally with the read-only
verifier role. After `npm run migrate`, from the repo root:

```bash
docker compose exec -T postgres psql -U postgres -d agentgate < scripts/init-dev.sql
# or, with psql installed on the host:
psql postgres://postgres:postgres@localhost:5432/agentgate -f scripts/init-dev.sql
```

This creates a `verifier_dev` login (password `verifier_dev_password`) in the
`agentgate_verifier` role (migration 016). It is for local development only. Then, from
`packages/gateway` after `npm run build`:

```bash
export DATABASE_URL_VERIFIER=postgres://verifier_dev:verifier_dev_password@localhost:5432/agentgate
set -a; . ./.env; set +a        # AUDIT_HMAC_KEYS and AUDIT_HMAC_ACTIVE_KEY_ID
npm run export-head -- --out /tmp/head.json
npm run verify-chain -- --head /tmp/head.json   # {"ok":true,"count":N}
```

## Tool catalog and resource allowlists

The gateway loads a JSON tool catalog: `$CATALOG_PATH` if set, otherwise
`packages/gateway/config/tools.json`, in which every call is blocked (see
[Choose a tool catalog](#4-choose-a-tool-catalog)). Each tool entry can restrict which
resource values an agent may target via `resourceAllowlist`.

**`resourceAllowlist` uses exact-match, not prefix-match.**
When a payload field value is checked against `resourceAllowlist`, the check is:
```
allowlist.includes(resolvedResourceKey)
```
Entries are exact strings. A payload value of `"my-org/my-repo/subdir"` is **not** allowed by an
entry of `"my-org/my-repo"` — the two strings are different. Use the exact value the agent will send.

A tool that names a `resourceKey` or `resourceField` but has a missing or empty
`resourceAllowlist` blocks every call. A list whose entries can never match (e.g. `"acme"` for
the key `{owner}/{repo}`) also blocks every call but is not flagged by the warning, the banner
or System health.

A demo catalog (`packages/gateway/config/tools.demo.json`) shows the three GitHub tools with
allowlists set to `["demo-org/demo-repo"]`. Copy and edit it to restrict your own deployment;
don't commit personal repos to `config/tools.json`. Changing the catalog changes its version:
runs still waiting for approval then fail with `CATALOG_CHANGED` when someone tries to approve
them.

## What is in place

| Area | Guarantee | Where |
|---|---|---|
| State machine | Pure transitions, terminal states final, no self-approval, TTL + payload-hash binding | `src/state-machine/machine.ts` |
| Concurrency | Every transition is a compare-and-set on `current_state` | `src/state-machine/repository.ts` |
| Approval queue | Pending runs are the `action_runs` rows in `pending_approval`, served by a partial index; a decision is a compare-and-set on that row (the separate `pending_approval` table was dropped in migration 015) | `migrations/015_drop_pending_approval.sql`, `repository.ts` |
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

`--out` replaces an existing file at that path, so use a new name to keep an earlier head.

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
Everything returned is read from the run's HMAC-verified audit events, not the row alone; a run the
audit log can't prove answers `409 AUDIT_PROOF_FAILED`.

| Field | Present when |
|---|---|
| `state` | Always. The run's current state; may be non-terminal (e.g. `pending_approval`), so poll until terminal. |
| `reason_code` | The run's latest state transition carries a reason code (e.g. `BLOCKED_*`, `REJECTED_BY_APPROVER`, `PAYLOAD_HASH_MISMATCH`). |
| `rejection_note` | The run was rejected and the approver left a note. |
| `receipt` | A signed receipt exists (`{ receipt, signature }`, see below). Requires receipt signing to be enabled; written in the approve/reject transaction. If rows name the decision but none has a valid signature, `receipt_invalid: true` instead. |
| `output` | `state` is `executed` and the tool output is still stored. The connector's response, unredacted. |
| `output_unavailable` | `state` is `executed` but there is no `output`: `expired` (past the retention window), `too_large` (over 256 KB canonical JSON, never stored), or `not_stored` (any other reason, e.g. the output could not be encrypted, or the run predates output storage). |
| `failure` | The connector call failed: `{ status_code?, message }`. `status_code` is GitHub's HTTP status (absent for timeouts and network errors); `message` is GitHub's error message with control characters removed, cut to 300 characters. The message is kept with the run, not in the audit log; the audit event holds an HMAC of it, and a stored message that no longer matches is replaced by a notice. |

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

When receipt signing is configured, each approval or rejection (API, UI or Slack) produces a signed receipt stored in `approval_receipts`, written in the decision's own transaction. A run rejected for a third wrong binding hash gets none (see [Known limits](#known-limits)), and expired, blocked or auto-allowed runs have no decision to sign. Receipts use Ed25519 asymmetric signatures so they can be verified by any third party holding only the public key — no DB access or shared secret is required.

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
Any agent token can read any run's receipt, not only the agent that proposed the run (see
[Known limits](#known-limits)).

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

The verifier reads no database and needs no credentials — only the receipt JSON and the public key file (PEM or base64url DER). On success it prints `{"ok":true,"repaired":…,"repaired_at":…,"unverified":[…],"receipt":…}`: `repaired` is true for a receipt signed later by receipt repair, and `unverified` lists fields a backfilled receipt could not prove.

### Key rotation

Never delete old entries from `RECEIPT_SIGNING_KEYS`. To rotate, generate a new keypair, append `newId:<private>` to `RECEIPT_SIGNING_KEYS`, and change `RECEIPT_SIGNING_ACTIVE_KEY_ID=newId`. Old receipts remain verifiable using the old public key served by `GET /receipt-keys`.

### Receipt write failures

If the DB insert or signing step fails, the approval is **not** rolled back: the receipt insert is undone on its own (a savepoint), and the failure is logged and recorded as a `receipt_write_failed` audit event in the same transaction. A stored receipt counts only if its signature verifies with the gateway's keys; rows that don't (the database login can insert them) are ignored and logged as `receipt_invalid`. The gateway creates missing receipts by itself, at startup and on every sweeper cycle. It covers decisions from the last 7 days that are at least 2 minutes old, and signs only what it can prove from the HMAC-chained audit log: the decision, the proposal, the votes, the approver's identity, and the TTL and quorum threshold recorded in the decision event. Anything it can't prove is refused and logged as a security error (`receipt_repair_refused`). A repaired receipt carries `repaired_at` inside its signed content, and `verify-receipt`, `verify-evidence`, the API and the UI all show it.

Decisions made while signing was off are never repaired automatically. An operator can backfill them with `npm run repair-receipts -- --dry-run --since <time> --include-unmarked`, then the same command with `--confirm` instead of `--dry-run`. Such receipts list the fields the audit log can't prove in a signed `unverified` field. See "Missing approval receipts" in `docs/operations.md`, including what repair can't detect.

## Auditor Button — evidence packs

An evidence pack bundles everything needed for offline verification of a completed run: the run record, its full audit-event chain slice, and the per-run approval receipt (if one exists). It is exported as a single JSON file and verified entirely offline — no database, no credentials.

### Exporting evidence

```
GET /actions/:correlationId/evidence     (approver token required)
GET /agents/:agentId/evidence?from=&to=  (approver token; ISO-8601 timestamps; max 30 days / 500 runs)
```

Returns an `EvidenceBundle` JSON object. Save it to disk for archival or offline verification. Each export is recorded as an `evidence_exported` audit event first; if that can't be written (for example during a database outage) the endpoint answers `503` with `Retry-After` and returns no bundle.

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

> **Unverified data:** Audit events the gateway can't verify are never used, and never dropped silently: they are counted in each run's `unverified_events`, and runs left out of an agent export in the bundle's `excluded_runs`. `verify-evidence` reports both. See "Evidence exports over unverified data" in `docs/operations.md`.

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
- **Env mode has exactly one approver identity**, so `TIER3_APPROVAL_QUORUM > 1` is incompatible with `IDENTITY_TABLE_MODE=env` and throws at boot. Set `IDENTITY_TABLE_MODE=db` to use quorum with multiple approver identities; see [Several approvers](#several-approvers-identity_table_modedb). The web UI casts only one vote.

**Evidence and receipts:**

Approved quorum runs include `approver_ids` (all voters) and `quorum_threshold` in the receipt, and a `quorum_votes` array in each evidence run. `verify-evidence` checks that `approver_ids.length >= quorum_threshold` for approved receipts.

**GET `/approval/:id`** includes `quorum_threshold` and `votes_so_far` for agents polling their run status.

## Known limits

Confirmed in the code as of this version. Each one is a reason the status is pre-release.

- **Approved runs never age out.** The TTL applies only while a run waits for approval. Once
  `approved`, a run has no reject, expire or cancel transition (`state-machine/machine.ts`),
  and the executor claims every `approved` run whatever its age
  (`executor/worker.ts`). Turning the executor on runs every earlier approval in that database.
- **The catalog version isn't checked at execution.** Approving fails with `CATALOG_CHANGED`
  if the catalog changed while the run was pending, but the executor doesn't compare versions.
  A run approved under an older catalog is executed under the current one; only the resource
  allowlist is checked again, against the current catalog.
- **Any agent can read any receipt.** `GET /approval/:id/receipt` checks only that the caller
  is an agent or an approver, not that the agent proposed the run. Anyone with an agent token
  and a correlation ID sees the tool name, decision, approver ID(s), binding hash and decision
  time. (`GET /approval/:id` and `GET /actions/:id/result` do check the agent.)
- **`outcome_unknown` runs are never resolved or purged.** No API, CLI or job moves them on;
  only a late result from the call that was already in flight can turn them into `executed`
  or `failed`. They get no retention date, so the retention purge never deletes them. Check
  the target system by hand.
- **A third-strike rejection writes no receipt.** After three approve attempts with a wrong
  binding hash the run is rejected with `PAYLOAD_HASH_MISMATCH`, but no signed receipt is
  written for it. The rejection is in the audit chain.
- **The web UI is one approver.** It sends every request with its single `APPROVER_TOKEN`, so
  it can cast one vote. With `TIER3_APPROVAL_QUORUM=2` or more, a tier-3 run can't be
  completed from the UI: the other votes must come from other approver identities through
  the API (Slack can't approve destructive runs). See
  [Several approvers](#several-approvers-identity_table_modedb).
- **Health checks don't cover the executor, the sweeper or the connectors.** `/health` answers
  `{"ok":true}` while the process runs; `/ready` checks only the database and the loaded
  catalog. A stopped executor or sweeper loop, or a failing GitHub connection, doesn't show
  there (tripped circuit breakers show on the UI's System health page).
- **Hidden-character warnings let one variation selector per visible character through.**
  The UI marks invisible characters in agent-supplied text, but a single U+FE00–FE0F right
  after any visible character is treated as an emoji presentation selector and shown as
  text, not counted, even after a letter (e.g. `admin` + U+FE0F). Two strings can therefore
  look identical without a warning. U+E0100–E01EF and repeated selectors are always marked.
  Allowlist checks are exact, so such a string doesn't match an allowlist entry.
- **A database superuser can still drop the audit triggers.** The HMAC chain makes a rewrite
  detectable; exporting the chain head off the host makes it provable
  ([operations guide](docs/operations.md)).

## Before turning on the executor

`EXECUTOR_ENABLED=true` makes the gateway call GitHub for real. Before you set it:

- [ ] **Use a new database with no earlier approvals.** Existing `approved` runs can't be
      cancelled and will execute as soon as the executor starts, however old they are.
      Don't enable it on a database you used for testing with the executor off.
- [ ] **Point it at a separate test repository**, and allowlist only that repository in your
      catalog copy (`CATALOG_PATH`). Don't rely on `config/tools.demo.json`.
- [ ] **Give it a token with the smallest scope:** a fine-grained token for that one
      repository with only *Issues* and *Pull requests* read and write (the connector calls
      the issues and pulls endpoints only). Store it in `GITHUB_TOKEN_FILE` rather than `.env`
      where you can.
- [ ] **Review the approved runs first:** History → Approved lists what would run. If
      anything there shouldn't happen, start over with a new database.
- [ ] **Watch for `outcome_unknown`** afterwards (History → Outcome unknown): those calls may
      or may not have taken effect, and nothing resolves them.

## Limitations to understand before deploying

### Approver identities

By default (`IDENTITY_TABLE_MODE=env`) the gateway has one agent and one approver identity,
`AGENT_ID`/`AGENT_TOKEN` and `APPROVER_ID`/`APPROVER_TOKEN`. Every approval or rejection is
recorded under that one approver ID, so individual people are indistinguishable. For one
identity per person, use database mode below.

**Consequence for UI builders:** an approver token is a bearer secret that grants approval
power. Your UI must keep it on the server side and never expose it to the browser or
end-user. Treat it like a database password.

### Several approvers (`IDENTITY_TABLE_MODE=db`)

In database mode each agent and approver has its own token, managed with the
`manage-identity` CLI. Design and token handling: [ADR 009](docs/adr/009-per-human-approver-identity.md).

1. In `packages/gateway/.env`, remove `AGENT_ID`, `AGENT_TOKEN`, `APPROVER_ID` and
   `APPROVER_TOKEN` (the gateway refuses to start with them in this mode) and add:

   ```bash
   IDENTITY_TABLE_MODE=db
   TOKEN_HMAC_PEPPER=<openssl rand -base64 32 | tr -d '='>   # different from every other key
   TIER3_APPROVAL_QUORUM=2                                   # optional: two approvers for tier-3 runs
   ```

2. Create identities (after `npm run migrate` and `npm run build`, from `packages/gateway`).
   Each token is written once to its file (mode 0600; the file must not exist yet):

   ```bash
   mkdir -m 700 -p ~/pactra/tokens
   node --env-file=.env dist/cli/manage-identity.js create agent-01 --role agent --token-file ~/pactra/tokens/agent-01
   node --env-file=.env dist/cli/manage-identity.js create alice --role approver --token-file ~/pactra/tokens/alice
   node --env-file=.env dist/cli/manage-identity.js create bob --role approver --token-file ~/pactra/tokens/bob
   node --env-file=.env dist/cli/manage-identity.js list
   ```

   The CLI uses `DATABASE_ADMIN_URL`, `TOKEN_HMAC_PEPPER` and the audit keys, and writes an
   audit event for each change. `npm run manage-identity -- …` runs the same CLI but doesn't
   read `.env`, so export those variables first if you use it. Other commands: `rotate <id>`,
   `commit <id>`, `disable <id>`.

   - If the token file already exists, `create` exits with an error **but the identity is
     still created**, active, with a token nobody has. Give it a token with
     `rotate <id> --token-file <new-file>` then `commit <id>`, or `disable <id>`.
   - The gateway caches a successful token check for `AUTH_CACHE_TTL_MS` (default 5000,
     at most 30000; `0` turns the cache off). A `disable` or a committed rotation takes effect
     only after that, so a disabled token keeps working for up to 5 seconds by default.

3. Restart the gateway. Agents use their own token; put one approver's token (e.g. alice's)
   in `packages/ui/.env` as `APPROVER_TOKEN` and restart the UI.

**The web UI still can't complete a two-person quorum.** It acts as the one approver whose
token it holds. With `TIER3_APPROVAL_QUORUM=2`, approving a tier-3 run in the UI records one
vote (the panel says it needs 1 more approval, from another approver); the second must come
from another approver through the API:

```bash
# As bob: read the binding hash, then approve with it.
TOKEN=$(cat ~/pactra/tokens/bob)
HASH=$(curl -s http://localhost:3000/approval/<correlation-id>/detail -H "Authorization: Bearer $TOKEN" | jq -r .binding_hash)
curl -s -X POST http://localhost:3000/approval/<correlation-id>/approve \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"binding_hash\":\"$HASH\"}"        # {"status":"approved"} once the quorum is met
```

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
