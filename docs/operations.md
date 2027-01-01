# Pactra — Operations Guide

## Audit Chain Anchoring

The agentgate audit chain is append-only and HMAC-chained. To detect truncation or
tampering, regularly export the chain head to off-host storage and verify the chain
against that export.

The `scripts/audit-anchor.sh` script wraps the `export-head` and `verify-chain` CLI
tools for use in cron jobs and systemd timers. Run `npm run build` in `packages/gateway`
first. The script is not executable in the repository, so call it with `bash` (as below)
or `chmod +x` it once where you install it.

### Environment variables

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL_VERIFIER` | Yes | PostgreSQL connection string for the `agentgate_verifier` (read-only) role. Used by both `export-head` and `verify` subcommands. |
| `AUDIT_HMAC_KEYS` | Yes | Key ring (forwarded to CLI tools) |
| `AUDIT_HMAC_ACTIVE_KEY_ID` | Yes | Active key ID |
| `GATEWAY_DIR` | No | Path to `packages/gateway`; defaults to `../packages/gateway` relative to the script |

### Subcommands

#### `export-head <dest-dir>`

Exports the current chain head (seq_no, event_hash, signature) to
`<dest-dir>/audit-head-<timestamp>.json`.

```bash
bash scripts/audit-anchor.sh export-head /var/lib/agentgate/anchors
```

**Exit codes:**
- `0` — head exported successfully
- `2` — config/usage error (missing env vars, GATEWAY_DIR, or destination directory)
- `3` — could not complete after connecting (query or write failed)

#### `verify <head-file>`

Verifies the full audit chain against the DB and checks the given head file.
Run this after every export and before any chain-sensitive operation.

```bash
bash scripts/audit-anchor.sh verify /var/lib/agentgate/anchors/audit-head-20260101T000000Z.json
```

**Exit codes:**
- `0` — chain is valid and matches the head file
- `1` — chain or head mismatch (possible tampering or truncation)
- `2` — config error (missing `DATABASE_URL_VERIFIER` or `GATEWAY_DIR`), or the database
  couldn't be reached at all
- `3` — could not complete after connecting (the connection was lost mid-run, or another
  failure). Run it again; this is not a chain mismatch.

### Security note

The host running `export-head` holds `AUDIT_HMAC_KEYS`, the same key used to forge a chain.
Exported heads **must be stored off the database host** (e.g. a CI artifact, cold storage,
read-only object storage) so an attacker who compromises the DB cannot also forge a matching
export.

Tail truncation without an export file is undetectable: a prefix of the chain forms a valid
sub-chain. With an exported head, truncation is detected because the event at the exported
`seq_no` will be missing or mismatched.

---

## Scheduling with cron

Export the chain head every 6 hours and immediately verify:

```cron
# /etc/cron.d/agentgate-audit
0 */6 * * * agentgate bash /opt/agentgate/scripts/audit-anchor.sh export-head /var/lib/agentgate/anchors && \
  bash /opt/agentgate/scripts/audit-anchor.sh verify "$(ls -t /var/lib/agentgate/anchors/audit-head-*.json | head -1)"
```

Redirect stderr to a log file and configure alerting on non-zero exit codes.

---

## Scheduling with systemd timer

**`/etc/systemd/system/agentgate-audit-anchor.service`:**

```ini
[Unit]
Description=agentgate audit chain anchor export and verify
After=network.target

[Service]
Type=oneshot
User=agentgate
EnvironmentFile=/etc/agentgate/env
ExecStart=/bin/bash /opt/agentgate/scripts/audit-anchor.sh export-head /var/lib/agentgate/anchors
ExecStartPost=/bin/bash -c 'bash /opt/agentgate/scripts/audit-anchor.sh verify "$(ls -t /var/lib/agentgate/anchors/audit-head-*.json | head -1)"'
StandardOutput=journal
StandardError=journal
```

**`/etc/systemd/system/agentgate-audit-anchor.timer`:**

```ini
[Unit]
Description=Run agentgate audit anchor every 6 hours

[Timer]
OnBootSec=5min
OnUnitActiveSec=6h
Persistent=true

[Install]
WantedBy=timers.target
```

Enable with:
```bash
systemctl daemon-reload
systemctl enable --now agentgate-audit-anchor.timer
```

---

## Ad-hoc verification

To verify the chain at any time against the most recent exported head:

```bash
export DATABASE_URL_VERIFIER="postgres://verifier:password@db:5432/agentgate"   # an agentgate_verifier login
export AUDIT_HMAC_KEYS="k1:your-key-here"
export AUDIT_HMAC_ACTIVE_KEY_ID="k1"

latest=$(ls -t /var/lib/agentgate/anchors/audit-head-*.json | head -1)
bash scripts/audit-anchor.sh verify "${latest}"
```

The script reads only `DATABASE_URL_VERIFIER`; with just `DATABASE_URL` set it stops with
exit code 2. For a local dev login, see "Optional: a read-only login for `verify-chain`" in
the README.

Exit code 0 means the chain is intact and matches the exported head.
Exit code 1 means a mismatch was detected — investigate immediately.

## Integration test database

`npm run test:integration` wipes the database it is given (`DROP SCHEMA public CASCADE`)
and changes cluster-wide roles (`ALTER ROLE agentgate_app PASSWORD …`, test-only roles).
Never run it against a server that hosts a database you care about, including a local
dev server with a gateway running on it.

- **Server:** the `postgres-test` service in `docker-compose.yml` (`127.0.0.1:5433`,
  data on tmpfs, database `agentgate_test`). Start it with `docker compose up -d postgres-test`.
- **Variable:** the tests read only `TEST_DATABASE_URL`. They never fall back to
  `DATABASE_URL`. `packages/gateway/.env.test` is read if present, and only for
  `TEST_DATABASE_URL`; `.env.test.example` holds the local value.
- **Guard:** before any suite runs, and again before each reset, the tests refuse unless
  - the connected database's name ends in `_test`;
  - it has the comment `pactra:disposable-test-database`, set by
    `scripts/initdb-test-database.sql` (the postgres-test init script) or by the
    "mark test database" step in CI;
  - `TEST_DATABASE_URL` doesn't name the same host, port and database as `DATABASE_URL`
    or `DATABASE_ADMIN_URL` in the shell.

  A refusal happens before anything is dropped or altered. The guard lives in
  `packages/gateway/test/helpers/testDb.ts`. Unit tests (`npm test`) need no database.
- **CI** uses its own Postgres service, sets `TEST_DATABASE_URL`, and marks `agentgate_test`
  before the integration step.
- **Upgrading an older checkout:** the old setup kept `agentgate_test` on the dev server
  (port 5432). Nothing uses it any more. You can drop it there
  (`DROP DATABASE agentgate_test;` as `postgres`) or leave it; the tests will refuse it
  because it has no marker.

## UI address (APP_URL)

The UI refuses sign-in, sign-out, approve, reject and evidence export unless the request's
`Origin` header (or, when Origin is missing, its `Referer`) matches `APP_URL`.

- **Value:** the origin users open the UI at, e.g. `https://approvals.example.com`, given as
  scheme, host and optional port. A trailing slash and capitals in the host are normalised
  away. A path, query, fragment, user name or password, or a scheme other than http/https,
  is refused.
- **Read at runtime:** change it and restart the UI. No rebuild is needed.
- **Missing or invalid:** in production the UI stops at startup with
  `[agentgate] Fatal: APP_URL is not set. …` (or what is wrong with it). In development,
  sign-in and sign-out answer `500 APP_URL_NOT_SET` / `500 APP_URL_INVALID`, and the
  sign-in page says what to set.
- **Old name:** `NEXT_PUBLIC_APP_URL` is still accepted when `APP_URL` isn't set. Next.js
  substitutes `NEXT_PUBLIC_*` values at build time, so before this change a new value needed
  a rebuild. Move the setting to `APP_URL`.

## Health checks and what they don't cover

- `GET /health` answers `{"ok":true}` whenever the process is running (liveness).
- `GET /ready` answers `503` with `db_unavailable` or `catalog_not_loaded` until the database
  answers and the catalog is loaded, then `{"ok":true}` (readiness).

Neither checks the executor or sweeper loops, or the GitHub connector. Watch the gateway's
logs for executor and sweeper errors, the UI's System health page for tripped circuit
breakers, and History → Outcome unknown for calls that may or may not have taken effect.
Runs in `outcome_unknown` are never resolved or purged automatically; check the target
system and decide by hand.

## Database outages

A Postgres restart, a failover or an administrator ending connections
(`pg_terminate_backend`) doesn't stop the gateway. It keeps running, refuses what it can't do
safely, and picks up again on its own once the database is back. No restart is needed.

**Starting without a database is different:** if the database can't be reached at startup,
the gateway logs `fatal` and exits with status 1, as before. Let your process manager restart
it. It also exits 1 (`database role is not safe to run with`) if its database role has no
`statement_timeout` (0). Migration 007 sets 5 s for `agentgate_app`.

### What counts as "unavailable"

These errors mean the database can't be used right now. They give a 503 (or the executor and
sweeper back off), never a 500:

- the pool couldn't hand out a connection in time;
- SQLSTATE `57014` (statement timeout), `55P03` (lock timeout), `57P01`/`57P02`/`57P03`
  (shutdown, crash, starting up), `25006` (read-only transaction: connected to a standby,
  for example mid-failover), any class `08` (connection exception) or class `53` (out of
  disk, memory or connections);
- network errors: `ECONNREFUSED`, `ECONNRESET`, `ETIMEDOUT`, `EPIPE`, `ENOTFOUND`, `EAI_AGAIN`,
  `EHOSTUNREACH`, `ENETUNREACH`, `ENETDOWN`, `ECONNABORTED` (and Node's dual-stack
  `AggregateError` when every attempt failed with one of these);
- a connection that died (`Connection terminated unexpectedly`) or stopped answering
  (`Query read timeout`, see below).

**Silent network stalls.** A connection whose network path stops forwarding packets, without
closing, gives no error by itself. Two client-side limits notice it:

- **Query timeout.** The gateway's pool gives up on a query after the role's
  `statement_timeout` plus 5 s. It reads the role's `statement_timeout` from `pg_settings`
  at startup and logs both values in `database pool ready`. Postgres cancels a slow query
  first (`57014`), so this limit only fires when the connection itself stopped answering. The
  gateway then destroys that connection. Postgres sees it close and rolls back whatever it
  was doing. The CLIs use a fixed 60 s query timeout.
- **TCP keepalive.** Probes start after 10 s of idle time, so a dead peer is found while
  connections sit in the pool.

New connections time out after 5 s (`connectionTimeoutMillis`).

### While the database is down

- **API requests** that need the database get `503 {"error":"UNAVAILABLE"}` with
  `Retry-After: 1`. The connection pool reconnects by itself; there is nothing to reset.
- **`GET /ready`** answers `503 db_unavailable`; `GET /health` still answers `{"ok":true}`.
  Take the instance out of rotation on `/ready`, not `/health`.
- **The executor** stops claiming runs. It logs `executor: database unavailable; backing off`
  once (`warn`), retries after its poll interval (`EXECUTOR_POLL_MS`), doubling the wait each
  time up to 30 seconds, and logs `executor: database available again` (`info`, with
  `unavailable_ms`) when it gets through.
- **The sweeper** logs `sweeper step failed: database unavailable; skipping the rest of this
  cycle` (`warn`) and skips the rest of that cycle. After a failed cycle it waits twice as
  long as before (from `EXPIRY_SWEEP_INTERVAL_MS`, up to 60 seconds), and goes back to the
  normal interval after a clean one. Other step errors are logged at `error` as
  `sweeper step failed`.
- **Approvals.** If an approve or reject commits but the connection drops before the gateway
  answers, the caller gets a 503 even though the decision was applied. A retry then gets
  `409 INVALID_TRANSITION`. The web UI treats that answer, after a request it couldn't
  confirm, as "already decided" and shows the run's real outcome from its audit history
  instead of an error. API clients should check `GET /approval/:id` before deciding again.
- **Idempotency key mismatches** (same key, different payload) answer 503 instead of 409 if
  the `idempotency_mismatch` audit event can't be written. Retry the request.
- **Evidence export fails closed.** Both evidence endpoints write an `evidence_exported`
  audit event before returning the bundle. If that write fails, they answer 503 with
  `Retry-After` and return no bundle, so no export goes unrecorded. Retry later.

### What happens to a run that was executing

The executor never runs an external action twice, and a result it can't confirm ends as
`outcome_unknown`, never as a silent retry.

- **Claiming a run.** The executor moves a run from `approved` to `executing` and records the
  exact claim time (`execution_claimed_at`). If the connection drops while that change is
  being committed, the executor can't know whether the claim was saved, so it doesn't call
  the tool. Instead it queues a `failed` / `NOT_EXECUTED` result for that claim. Nothing was
  sent to the target system.
- **The circuit breaker check.** Between claiming a run and calling the tool, the executor
  checks the tool's circuit breaker again. If that check fails for any reason (database
  unavailable, permission error, a bug), the tool is not called and the run is recorded as
  `failed` / `NOT_EXECUTED` (queued if it can't be written). Errors other than "unavailable"
  are logged at `error` as `executor_breaker_check`.
- **After the call.** If the result (executed, or failed with the connector's error) can't be
  written, the executor queues it in memory. A queued result is never dropped. It leaves the
  queue only once it's written, or once the claim guard below says it no longer applies.
  - While the database is unavailable, the executor claims no new runs and retries each time
    the backoff allows.
  - If writing fails for any other reason, the result stays queued and is retried on every
    poll. That failure is logged at `error` as `executor_record_outcome`, then
    `executor_outcome_retry`, at most once a minute per run. The executor keeps claiming and
    running other runs meanwhile, because each queued result belongs to a different run.
- **The claim guard.** A queued result is applied only if the run still has exactly the claim
  time it was queued for. A `NOT_EXECUTED` result applies only while the run is still
  `executing` under that claim. A tool result also applies to an `outcome_unknown` run under
  that claim (a late result). A run that another executor has claimed since, or that has
  already been decided, is left as it is, and the log says `executor: queued outcome no
  longer applies to the run; nothing written`.
- **Shutdown.** On `SIGTERM` or `SIGINT` the executor waits for in-flight calls, then tries
  to write queued results for up to 5 seconds. Anything still unwritten is logged once at
  `warn` (`step: "executor_shutdown"`) with the affected `run_ids`. Those runs stay
  `executing` until the stale sweeper marks them `outcome_unknown`.
- **A gateway that dies mid-call** (crash, `kill -9`, power loss) leaves the run `executing`.
  After `EXECUTING_STALE_SECONDS` (default 300) the sweeper marks it `outcome_unknown`.

### Missing approval receipts

With receipt signing on, the receipt is signed and stored in the decision's own transaction
(since migration 027): a decision that commits has its receipt. A decision can still lack one:
- it was made by an older version, which wrote the receipt just after the commit, and the
  database or the gateway went away in between;
- storing the receipt failed (the decision then stands, with a `receipt_write_failed` audit
  event);
- the only rows that name it are junk (see below).

The gateway repairs these by itself, at startup and on every sweeper cycle. Repair holds the
receipt signing key. The database role it runs as can insert rows into `action_runs`,
`audit_events`, `quorum_votes` and `approval_receipts`. So repair never signs what those tables
merely say. It signs only a decision it can **prove** from the HMAC-chained audit log.

**A receipt counts only if its signature verifies.** Any number of `approval_receipts` rows may
name a decision (migration 027), because the database login can insert them. No row count or
row order decides which one counts (migration 028):

- **The decision's slot.** Every receipt the gateway writes carries a slot tag: an HMAC, under
  the audit key the decision event was written with, over the event's sequence number and hash.
  `(decision_seq_no, slot_tag)` is unique, and the gateway reads the receipt from there. The
  login can't compute the tag, so a row it inserts before the genuine one can't sit in the
  slot, and it can't copy the genuine row into the slot afterwards. The login can't choose row
  ids either (only the database does).
- **Receipts from before migration 028** have no tag. They are the rows with an id up to
  `receipt_legacy_cutoff.last_untagged_id`, fixed when 028 ran. All of them are checked, in
  pages of 1000, so a genuine one behind any number of older junk rows is found. Untagged rows
  inserted after 028 are never read.

A row counts only if it verifies with one of the gateway's receipt keys and names that exact
decision event (sequence number, hash, type, correlation ID). If none does and rows name the
decision, the gateway logs `receipt_invalid` once per decision (`error`, `security: true`, with
up to 10 of the rows' ids in `receiptRowIds`, from one bounded query). `GET
/approval/:id/receipt` then answers `409 RECEIPT_INVALID` and the evidence export sets
`receipt_invalid: true` on the run. A junk row never stops repair: the genuine receipt goes in
the slot next to it.

**What repair checks** before signing. It uses the chain's own verification code
(`src/audit/chain.ts`) and the audit HMAC keys.

1. **The decision event.** The decision is taken from the run's verified lifecycle: its
   events whose own HMAC (key ID, hash version) verifies, replayed as legal transitions. It is
   the approval (`pending_approval` to `approved`), or a rejection with `REJECTED_BY_APPROVER`.
   An event that doesn't verify (a later fake `approved`, say) is ignored and logged, so it
   neither gets signed nor blocks the real decision. Damage next to the event in the chain is
   an alert (`audit_neighbour_invalid`), not a refusal. Decisions made before correlation
   binding (migration 026) are left to the operator (`--include-legacy`, below).
2. **The proposal.** Exactly one verified `proposed` event, before the decision. The run row's
   proposer and idempotency key must match it.
3. **What was decided.** The tool name, payload hash and catalog version must agree between
   the proposed event, the decision event and the run row. While the encrypted payload still
   exists, it is decrypted and re-hashed, and must give the proposed payload hash.
4. **The receipt marker.** Since this version, when signing is on, every decision event
   records `receipt: {key_id, ttl_expires_at, quorum_threshold}` in its metadata, so the HMAC
   covers them. The run row's TTL and quorum threshold must match the marker. The decision
   must not be later than the TTL (with 60 s slack).
5. **Quorum votes.** Only verified `quorum_vote` events count; each must name its own approver
   and the proposed payload. There must be no duplicates and enough votes, and the final
   approval must be by the last voter. A single-approver run must have no votes. The
   `quorum_votes` table is not used: a row there proves nothing.
6. **The approvers.** No approver (or voter) may be the proposer.
   - With `IDENTITY_TABLE_MODE=env`, each approver must be the configured `APPROVER_ID`.
   - With `IDENTITY_TABLE_MODE=db`, each one needs an `identities` row with role `approver`
     and a verified `identity_created` event (role `approver`) before the act. There must be
     no verified `identity_disabled` event before it.

**When a check fails, nothing is signed.** The gateway logs
`receipt repair refused: the decision could not be proven from the audit log; no receipt
signed` at `error`, with `step: "receipt_repair_refused"`, `security: true`, the
`correlationId`, the failed `check` and a `detail`. Each refusal is logged once per process.
That decision is then left out, so it never blocks the others. Treat a refusal as a possible
tampering attempt. Run `verify` (see [Ad-hoc verification](#ad-hoc-verification)) and look at
the run's audit trail. A decision that fails for another reason (`receipt_repair_failed`) is
skipped for 10 minutes and then retried.

**Repair leaves these alone:**

- **Fresh decisions.** It only looks at decisions at least 2 minutes old (database time), so
  it never races the normal receipt write.
- **Old decisions.** It looks back 7 days at most.
- **Unmarked decisions.** Decisions with no receipt marker are never repaired automatically.
  That covers decisions made while signing was off, and decisions made by a version from
  before markers existed. Turning signing on doesn't backfill them.
- **Legacy decisions**, made before correlation binding (migration 026). Only
  `repair-receipts --include-legacy` signs them.
- **Other rejections.** A third wrong binding hash, expiry or policy gets no receipt, as
  before.

**Other behaviour:**

- Several instances can repair at once, as often as they like: a decision gets at most one
  receipt from the gateway, ever. A lock per decision serialises "is there a valid one? if not,
  store it", and the slot holds one row (a second insert does nothing). If the slot holds a row
  that doesn't verify (signed with a receipt key since removed from `RECEIPT_SIGNING_KEYS`),
  nothing more is stored and `receipt_slot_taken` (`error`, `security: true`) is logged.
- With signing off, repair does nothing and doesn't query the database.
- Repairs are logged as `receipt_repaired` (`info`) and counted in each `sweep cycle` line as
  `receiptsRepaired`. At startup the total is logged as `missing approval receipts created`.

**A repaired receipt says so.** It carries `repaired_at`: when repair signed it, in database
time. This field is part of the signed content, so removing it breaks the signature. Receipts
written at decision time don't have it. Old receipts verify as before. Several places show
which kind a receipt is:

- `GET /approval/:id/receipt` returns the stored receipt, field included.
- The web UI's "Verify receipt" panel shows a "Signed" line: "At decision time", or "Later,
  by receipt repair, at …".
- `verify-receipt` prints `repaired`, `repaired_at` and `unverified`.
- `verify-evidence` lists repaired receipts in `repaired_receipts`.

#### Backfilling with `repair-receipts`

Three kinds of decision are repaired only by an operator, on purpose: decisions older than the
7-day look-back, unmarked ones, and legacy ones (made before correlation binding). To do it, run the CLI with the gateway's own environment
(`DATABASE_URL`, `AUDIT_HMAC_KEYS`, `PAYLOAD_KEYS`, `RECEIPT_SIGNING_KEYS`, identity settings).

```bash
cd packages/gateway
# 1. Always first: lists what would be signed and what would be refused, with the failed check. Writes nothing.
npm run repair-receipts -- --dry-run --since 2026-01-01T00:00:00Z [--until <ISO time>] [--include-unmarked] [--include-legacy] [--limit N]
# 2. Only after reading the dry run: signs.
npm run repair-receipts -- --confirm --since 2026-01-01T00:00:00Z [--until <ISO time>] [--include-unmarked] [--include-legacy] [--limit N]
```

- One of `--dry-run` or `--confirm` is required. Signing needs `--confirm`.
- `--since` is required. The window applies to the decision time.
- Without `--include-unmarked`, only marked decisions are included.
- Without `--include-legacy`, decisions from before correlation binding are not even listed.
  With it, their receipt lists `correlation_id` in `unverified` (the decision event doesn't
  name its run's correlation ID, so the receipt's can't be proven).
- `--limit` (default 1000, at most 10000) caps how many decisions are examined. If `more` is
  `true` in the output, run again with a later `--since`.
- Every decision goes through the same checks as the automatic repair.
- Output is JSON: `would_sign` (dry run) or `signed` (confirm), `already_had_receipt` (a
  receipt that verifies was already stored), `junk_receipt_rows_for` (decisions with rows that
  don't verify), `refused` (with `check` and `detail`), `errors`, and the flags used.
- Exit codes: `0` nothing refused; `1` something was refused or couldn't be processed; `2`
  usage or configuration error (nothing written); `3` database unavailable.

**Unmarked (backfilled) receipts list what can't be proven.** An unmarked decision has no
chained record of the run's TTL or quorum threshold. No other audit event holds them, so they
**can't be proven at all**. The receipt copies them from the run row and lists them in a
signed field: `"unverified": ["quorum_threshold", "ttl_expires_at"]`. The API, the UI (a
warning naming the fields), `verify-receipt` and `verify-evidence` all show it. Only one thing
is still checked for these values: a quorum above 1 is refused unless the proposal was tier 3.
Against the app role, these columns are protected only by the table triggers.

#### What repair can't detect

- **Anyone holding the audit HMAC key** (or running the gateway's own code against the
  database) can write events that verify. Repair can't tell those from real ones. Protect the
  key like the receipt signing key.
- **The payload after the run is decided.** The encrypted payload is erased when a run ends.
  From then on, the payload check relies on the HMAC'd `proposed` event alone.
- **TTL and quorum threshold of unmarked decisions** (see above).
- **A genuine decision made with a stolen approver token** is a real decision. Repair signs
  it like the normal path would have.
- **The env-mode approver check uses the current `APPROVER_ID`.** After you change it, older
  genuine decisions are refused, not signed. Backfill them with the old setting if needed.
- **Inserted rows neither cause a signature nor block one.** Someone with the app role can
  insert fake events, votes and receipts next to a real decision. Fake events and votes are
  ignored (and logged); a fake receipt is ignored and the real one is signed next to it. Run
  columns changed past the triggers (by the owner, not the app role) still make the proof fail:
  that decision is refused and logged, never forged.

### After an outage

1. Check that `/ready` answers `{"ok":true}` on every instance.
2. Run `verify` (see [Ad-hoc verification](#ad-hoc-verification)). It should exit 0. If the
   connection drops while it runs, it exits 3 ("could not complete"), not 1, so run it again.
3. Look at History → Outcome unknown for runs that were mid-call during the outage, and check
   each one against the target system.
4. Search the logs for `executor_shutdown` lines (results not written before a shutdown) and
   `executor_outcome_retry` lines (results that keep failing to be written for a reason other
   than the database being down: the run stays `executing` until it's written).
5. Search the logs for `receipt_repair_refused` (`security: true`). Each one is a decision
   whose receipt was not signed because it couldn't be proven. See
   [Missing approval receipts](#missing-approval-receipts).

### Keeping it this way

Every database checkout goes through `withClient()` in `packages/gateway/src/db/pool.ts`. It
keeps an error listener on the connection for as long as it's checked out, and destroys a
broken connection instead of returning it to the pool. Before this, a connection that dropped
mid-query could crash the gateway with an uncaught `Connection terminated unexpectedly`. An
ESLint rule (`npm run lint`) rejects any other `.connect()` call under `src/`.

## If the gateway's database login is compromised

Threat model: someone has the `agentgate_app` password but none of the keys (audit HMAC,
payload, receipt signing). Nothing they do may cause an execution without real authorisation,
forge a record or receipt, or leave damage that outlasts the steps below. Disruption that ends
once they are cut off (held locks, used-up connections or disk) is possible, and is covered
under [While they are connected](#while-they-are-connected).

### Cut them off

Stop every gateway instance, run `rotate-app-login` as the database owner, then remove what they
left behind with `recover-runs` (see
[Recovering from a compromised database login](#recovering-from-a-compromised-database-login)),
and only then restart every gateway instance with the new password. The new password is the one in `DATABASE_URL`, the URL the restarted gateway will use
(or stdin with `--password-stdin`). It must be 16–1024 printable ASCII characters without
spaces. It never appears on the command line, in the output, or in the database's own logs: the
command sends PostgreSQL only a SCRAM-SHA-256 verifier.

```bash
cd packages/gateway
npm run build
# DATABASE_ADMIN_URL: the owner, as for migrations. DATABASE_URL: agentgate_app with the NEW password.
npm run rotate-app-login
# or, with the new password in a file only you can read:
npm run rotate-app-login -- --password-stdin < new-password.txt
```

One command does all of this, in this order:

1. `ALTER ROLE agentgate_app NOLOGIN`, so no new session can start.
2. Ends every `agentgate_app` session (theirs and the gateway's), and waits until none is left.
3. In one transaction: removes every session default stored on the login, for every database
   (`RESET ALL`, and `IN DATABASE <db> RESET ALL` for each database that has one), sets
   `statement_timeout` / `lock_timeout` back to migration 007's values (5 s / 3 s), sets the new
   password and `LOGIN`.

It prints a JSON summary (setting names only, never values): `settings_removed` as
`<database>:<name>` (`*` = every database), `sessions_ended`, and `prepared_transactions` (see
below). Exit 0 means done. Exit 1 means it failed, and the output says whether the login was left
`NOLOGIN`. In that case the gateway can't connect until you run the command again. Exit 2 means
a usage or configuration error, and nothing was changed. If you had tuned the two timeouts,
set them again afterwards.

A plain `ALTER ROLE agentgate_app PASSWORD ...` is not enough. Any role can store session
defaults on itself (`ALTER ROLE <itself> SET ...`), and they outlive a password change and every
session. Some act before the first query on a new session:
- `local_preload_libraries = 'nope'` makes every login fail.
- `idle_session_timeout = '1ms'` ends each session as soon as it is idle.

The login can also change its own password between your `ALTER ROLE` and the end of its
sessions. The order above closes both.

### Recovering from a compromised database login

The whole procedure, in order. Each step is its own command, so a failed step never undoes an
earlier one (the password rotation is committed before recovery starts):

1. **Stop every gateway instance.** `recover-runs --apply` refuses while any session of
   `agentgate_app` (or of another member of `gateway_role`) is connected.
2. **Rotate the login:** `npm run rotate-app-login` (above).
3. **Take a backup** of the database as the owner, and keep it with the incident record:
   `pg_dump --format=custom --file=pactra-before-recovery.dump "$DATABASE_ADMIN_URL"`.
   **Never run `--apply` without one:** removed runs can only come back from it.
4. **Dry run:** `npm run recover-runs`. It changes nothing and prints JSON:
   - `examined`, `genuine`, `junk`: runs in every state, and how many of each kind;
   - `byState`: genuine and junk runs per state;
   - `junkByReason`: why each junk run is junk;
   - `junkByKeyId`: the audit key id on each junk run's first `proposed` event (`none` if it has
     none, `invalid` if the id isn't a valid key id; after 20 ids, `other`);
   - `junkUnderRetiredKey`: junk runs whose `proposed` event names a *retired* key id (below);
   - `junkUnderUnknownKey`, `unknownKeyIds`: junk runs whose `proposed` event names a key id that
     is neither in the ring nor retired, and those ids (up to 20). **These may be genuine runs whose
     key is missing** (below);
   - `junkFailedVerification`: junk runs whose first `proposed` event names a key id that *is* in
     the ring and doesn't verify. **This can be tampering, or a wrong key value or an environment
     problem, so genuine runs may be listed** (below);
   - `warnings`: the counts above, in plain words, when they aren't 0;
   - `junkFingerprint`: a SHA-256 over the sorted junk run ids with their states, and the sorted
     ids of the receipts naming them. `--apply` needs it;
   - `junkReceipts`: receipts that name junk runs;
   - `genuineRowDiffers`: genuine working-state runs whose row says something their audit events
     don't (moved by the login). They are kept, and the gateway reads them from the chain (see
     the table below);
   - `breakerRows`, `breakerTripped`, `breakerToolsSample`, `rateCapRows`: what is in
     `circuit_breaker` and `rate_cap` (all of it is removed);
   - up to 20 correlation IDs of each kind.

   Read it before going on, the `warnings` first. A genuine run you expected to see counted as
   junk means a key is missing from the ring: stop and find it. If `junkUnderUnknownKey` is not 0,
   look at `unknownKeyIds`: an id you recognise (an old audit key that was never registered, for
   example on a database upgraded with only a newer key) means those runs are probably genuine.
   Put that key in the ring, register it (`npm run register-audit-keys`) and run the dry run again.
   If `junkFailedVerification` is not 0, and especially if every run is junk, check the ring's
   values and the database first (see the safety net below) before believing it.
5. **Apply** (only with the backup from step 3): `npm run recover-runs -- --apply --expect-junk <fingerprint>`, where `<fingerprint>`
   is the `junkFingerprint` the dry run printed. It refuses if the junk set is different now: a
   different set of runs or receipts, even of the same size, or a junk run in another state (run
   the dry run again and see what changed). It also refuses while `junkUnderRetiredKey` is not 0,
   unless `--allow-retired-keys` (or put the retired key back in the ring, and those runs are
   checked), while `junkUnderUnknownKey` is not 0, unless `--allow-unknown-keys`, and while
   `junkFailedVerification` is not 0, unless `--allow-failed-verification`. Add any of them only once
   you are sure those runs aren't yours: they are removed as junk. Runs with no `proposed` event
   need no flag.
6. **Restart every gateway instance** with the new password.

Both commands need `DATABASE_ADMIN_URL` (the owner) and the gateway's `AUDIT_HMAC_KEYS` /
`AUDIT_HMAC_ACTIVE_KEY_ID` (or their `_FILE` mounts). They never print a key, and refuse a ring
whose value for a registered id doesn't match its check value
([Audit key check values](#audit-key-check-values)). Exit 0: done (dry
run or applied). Exit 1: refused or failed, and nothing was changed. Exit 2: usage or
configuration error.

**What is junk.** A run, in any state, whose first `proposed` event (the lowest `seq_no` naming
the run) doesn't verify under a key in the ring, or that has none. The event's HMAC covers the
run id. The gateway writes a run's row and that event in one transaction, so every genuine run
has one, and it is the run's first: nobody else knows the run id before that transaction
commits, and the database refuses a run whose id already has events (migration 026). `proposed`
events the login appends later, naming a genuine run, change nothing and aren't even read.
Junk in a finished state matters too: the login can leave `retention_delete_at` empty or set it
to the year 9999, so retention would never remove it. Nothing the login can add makes a junk
run look protected:
- An event with no key id, or one that isn't a valid key id, is junk for certain: the gateway
  never writes one.
- An event under a key id that isn't in the ring can't be checked, so its run is counted as junk,
  but it may be genuine. If a *registered* id in use is missing from the ring, the command refuses
  to run at all. An id that is neither in the ring nor registered is either made up by the login
  or a key the gateway used but nobody registered (an upgrade with only a newer key in the ring
  and registry looks exactly like this), so `--apply` refuses to remove such a run unless
  `--allow-unknown-keys`. An event under a *retired* id (migration 030) can't be checked any more
  either, so `--apply` refuses to remove such a run unless `--allow-retired-keys`. The login can
  add junk under made-up ids to force the operator to decide; it can't make a junk run genuine.
- **Safety net, whatever the cause.** An event under a key id in the ring that fails its HMAC is
  what tampering looks like, but also what a wrong key value or this machine reading stored events
  differently looks like. Until migration 031, `--apply` removed genuine runs with no warning in
  both of these cases: the right key id with a different value in the ring, and the database's
  `DateStyle` set to `'German, DMY'` (no stored event verified). Those two causes are now stopped
  at the source ([Audit key check values](#audit-key-check-values),
  [Database session settings](#database-session-settings)), and for any other cause `--apply`
  refuses while there is such a run, unless `--allow-failed-verification`. The login can force
  you to decide (any junk event under `k1` with a bad HMAC counts), but it can't make a junk run
  genuine.
- A receipt protects nothing on its own. A genuine receipt exists only for a verified decision,
  and a verified decision only on a run with a verified proposal, which is kept anyway. Receipts
  naming junk runs are removed with them, without checking their signatures: a made-up key id
  there can't block the command.

**What `--apply` does**, in one transaction: locks `action_runs`, `approval_receipts`,
`quorum_votes`, `circuit_breaker` and `rate_cap` against writes, checks for gateway sessions,
classifies every run, checks the junk set's fingerprint against `--expect-junk` and the retired
and unknown key ids, removes the junk runs' receipts
and the junk runs (their quorum votes go with them) with the two delete guards
(`trig_action_runs_delete`, `approval_receipts_no_mutate`) disabled for that transaction only,
empties `circuit_breaker` and `rate_cap`, and enables the guards again. Before committing it
checks that both guards are enabled, that no junk run is left and exactly the genuine runs
remain, that exactly the junk receipts were removed, and that both tables are empty. Anything
else rolls the whole transaction back (`final check failed ... everything was rolled back`).
Running it again removes nothing.

Why the breaker and rate tables are emptied rather than filtered: every gateway is stopped, the
gateway's own state there is short-lived (a trip lasts `CIRCUIT_BREAKER_RESET_SECONDS`, a rate
window one minute), and any rule for telling the login's rows from the gateway's could be met by
the login. Losing the gateway's own rows costs at most five more failures per tool before it
trips again, and one minute of read quota.

Tested on databases written by real older gateways (the commits before migrations 026 and 028,
`packages/gateway/test/fixtures/legacy/`, upgraded with every later migration): every one of
their runs, in every state, is genuine, and `--apply` removes none of them. **Upgrade and
recovery are tested back to commit `e2ab222` only** (the gateway before migration 026). A
database written by an older gateway may hold runs these checks were never run against: read the
dry run carefully there, by state and by key id, and expect genuine runs among the junk until you
have shown otherwise. Restore from the backup if `--apply` removed one.

**What stays.** Junk audit events: the chain is append-only and later genuine events link to
them, so deleting them would break `verify` for genuine history. Readers skip them and log a few
of them per read plus a count (`audit_event_unverified`, `audit_event_unverified_more`). Two
effects of them are still open (see [Open before any pilot](#open-before-any-pilot)).

#### The gateway's own clean-up (best effort)

At startup, before its pool opens, the gateway puts right the defaults stored on its login for its
own database. It does this on a session whose startup options override the defaults it knows
can stop the clean-up: the timeouts, read-only, `search_path`, `role`,
`local_preload_libraries`, `idle_session_timeout` and `exit_on_error`. It removes every default
except `statement_timeout` and `lock_timeout`. It sets those two back to 5 s / 3 s if they are
missing or outside 1 s–10 min (statement) or 100 ms–10 min (lock). Anything it changed is logged
once as `db_role_settings_reset` (`security: true`, setting names only). Don't keep your own
role-level settings on `agentgate_app`: the gateway removes them. Tune the two timeouts within
the bounds above.

What it can't cover, and why `rotate-app-login` is the recovery:
- **A stopping default that isn't on its override list.** The clean-up session never starts, so the
  gateway exits at startup with `could not verify DB role`. One example is `transaction_timeout`
  on PostgreSQL 17 and later: the gateway can't name it, because an unknown parameter fails the
  login on 16. Another is any such parameter a later PostgreSQL adds.
- **Defaults stored for other databases.** The gateway connects to one database. They don't
  affect it, but `rotate-app-login` removes them too.
- **Changes made while the gateway runs.** New connections pick them up until the next restart.
- **The password.** The login can change its own password. Only the owner can take it back.

### What they can't leave behind

- **A halted audit chain.** The database accepts an `audit_events` row only at the chain
  head + 1 with `prev_event_hash` equal to the head hash, and moves the head in the same
  statement (migration 026). No role but the owner can write `audit_chain_head`. Before this,
  one row stored past the head made every later append fail with a duplicate key, for good.
- **Junk audit rows that count.** A row appended without the HMAC key is never verified. The
  gateway ignores it and logs `audit_event_unverified` or `audit_neighbour_invalid`
  (`security: true`), and later events chain onto it. The rows can't be deleted, so `verify`
  reports the first one (exit 1) from then on. Keep that report with the incident record.
- **Stored session defaults.** `rotate-app-login` removes them in every database (above). The
  gateway's own startup clean-up is a second line, not the recovery.
- **Prepared transactions.** These outlive sessions and keep their locks. PostgreSQL disables
  them by default (`max_prepared_transactions = 0`), and the gateway doesn't use them: keep it
  0. If it isn't, `rotate-app-login` reports how many the login owns (`prepared_transactions`).
  List them with `SELECT gid, owner FROM pg_prepared_xacts;` and run
  `ROLLBACK PREPARED '<gid>'` for each one owned by `agentgate_app`.

### What they can leave behind, and how to clear it

These rows can't be prevented without the keys in the database: the gateway itself needs the
same writes. None of them can cause an execution or a valid receipt.

| Left behind | Effect | Clear it (as the owner) |
|---|---|---|
| Runs inserted under an agent's future idempotency key | Never the answer: a row counts only if its run's first `proposed` event verifies. Each junk row costs one check per gateway process ([figures](#junk-under-an-idempotency-key)). One whose `proposed` event names a *registered* audit key id that isn't in the ring (a retired one) makes that key answer `409 AUDIT_PROOF_FAILED` (`audit_key_missing`), unless an older run under the key verifies. | `recover-runs` removes them, in any state (`--allow-retired-keys` for one that names a retired id). |
| Junk `proposed` events under an agent's idempotency key, with no run row | Nothing: they are never read. Before the lookup went by run row, each request under the key read all of them, and **one** naming a retired audit key id made the key answer `409` for good. Events can't be deleted, so neither ended with a password rotation. | Nothing to do (disk only). |
| A run row with no genuine proposal (any state), however many, with any `created_at` or TTL | The database sets `created_at` itself and refuses a TTL more than 7 days ahead or an `updated_at` in the future (029). The queue and History hide such rows and say how many there are (`unverified_hidden`; see [Junk rows in the run lists](#junk-rows-in-the-run-lists)). The executor and the sweeper skip them and write nothing for them (logged once per instance as `run_unverified_skipped`). Status, result, detail and evidence answer `409 AUDIT_PROOF_FAILED`; deciding it is refused. In a finished state with no retention date (or the year 9999) retention never removes it, and it counts towards an agent's 500-run evidence export limit. | `recover-runs` (every state, since this change). |
| Genuine runs moved to another state, or `execution_result` / `failure_message` rewritten | Nothing executes or is decided on the row's word. Status, results, the runs list and evidence take the state from the chain (logged as `run_row_mismatch`). A rewritten failure message is replaced by a notice; a rewritten `execution_result` is left out of evidence (`execution_result_unverified`). A genuine pending run moved this way can't be decided any more (`409 AUDIT_PROOF_FAILED`) until its TTL ends it. | Re-propose under a new key. The audit chain holds the true lifecycle. |
| A junk `execution_claimed` event for a genuine run | Since migration 028, ignored and logged (`audit_event_unverified`): only a claim that verifies makes a later claim a replay, and the one-claim index is per (run, gateway claim tag). The run executes once. | Nothing to do. |
| Junk `quorum_votes` rows | Ignored: only verified `quorum_vote` events count, and the real vote is recorded. | Nothing to do (disk only). |
| Junk audit events next to a run (fake decisions, votes, binding-hash strikes) | Ignored and logged (`audit_event_unverified`). `verify` reports the first one. | Keep the report with the incident record. |
| Junk `approval_receipts` rows | Ignored. Repair signs the real receipt into the decision's slot, which junk can't take. A decision with only junk rows answers `409 RECEIPT_INVALID` (logged as `receipt_invalid`). Rows the login inserted before 028 are still read for that decision (up to the cutoff), which costs time, not correctness. | Nothing to do; for an unmarked or legacy decision, run `repair-receipts` (see [Missing approval receipts](#missing-approval-receipts)). |
| `circuit_breaker` rows | Since migration 030 the database bounds them: count 0..1000, times finite and not ahead of its clock, a trip has an end at most one day ahead. The gateway ignores a trip that ends later than its own `CIRCUIT_BREAKER_RESET_SECONDS` from now (logged once per tool as `breaker_row_ignored`), so a trip it didn't write blocks a tool for at most that long after the login is cut off. `GET /circuit-breakers` (and the UI) report `tripped` by the same rule, not the row's flag, and mark a trip the gateway ignores with `trip_ignored`. Its writer caps the count and re-arms a trip that ended or isn't one it wrote, and a breaker update that fails never stops an outcome being recorded (`breaker_update_failed`). Before 030, a count at 2147483647 made the outcome transaction fail with `integer out of range`, and a trip with no end blocked the tool for good. | `recover-runs --apply` empties the table. |
| `rate_cap` rows | Since 030: count 0..1,000,000, `window_start` not ahead of the clock; the gateway caps its increment and the sweeper removes windows ahead of the clock. A full current-minute row escalates reads for the rest of that minute. Before 030, future windows with huge counts made reads escalate when those minutes came, and a count at 2147483647 made the read fail. | `recover-runs --apply` empties the table. |
| A `tool_catalogs` row under a version the gateway hasn't recorded yet | Since migration 028 the gateway still records its own copy (one row per version and content), and logs `tool_catalog_mismatch` (`error`, `security: true`) at every start while other content sits under its version. The gateway uses its own file either way. | Delete the other row in replica mode: `BEGIN; SET LOCAL session_replication_role = replica; DELETE FROM tool_catalogs WHERE version = '<v>' AND md5(content::text) <> '<md5 of the genuine row>'; COMMIT;` |
| Junk rows in append-only tables, large objects (`lo_create`) | Disk use only. | `SELECT lo_unlink(oid) FROM pg_largeobject_metadata WHERE lomowner = 'agentgate_app'::regrole;` |

### Keys the login could pre-occupy

Every table `agentgate_app` can insert into, and every key in it the login could choose or
take before the gateway (migration 028; attacked in
`packages/gateway/test/keySquatAttacks.integration.test.ts`, upgrade in
`migration028.integration.test.ts`):

| Table | Key | Before 028 | Now |
|---|---|---|---|
| `approval_receipts` | `id` (identity) | The login could choose it (`OVERRIDING SYSTEM VALUE`): rows with lower ids hid a genuine receipt from a 1000-row lookup, and rows at the ids the sequence hands out next made genuine inserts fail, so decisions committed without receipts. | INSERT on the gateway's columns only (not `id`, not `created_at`). Ids were renumbered 1..N, so no earlier row sits where the sequence goes. Lookups use the decision's slot. |
| `approval_receipts` | `(decision_seq_no, slot_tag)` (unique) | — | Holds the gateway's receipt. The tag is an HMAC the login can't compute; copies of the genuine row can't reuse it. |
| `approval_receipts_id_seq` | the one sequence in the schema | No privilege (USAGE, SELECT, UPDATE all off) | Same, checked by test: `nextval`, `setval` and `ALTER SEQUENCE` are refused. |
| `action_runs` | `id`, `correlation_id` | Random v4 UUIDs chosen by the gateway at insert time: the login can't predict them. The insert trigger (026) refuses a run id that already has events or a correlation ID already used. | Unchanged. |
| `action_runs` | `(actor_id, idempotency_key)` | A row on an agent's next key made that key fail (`409`) for good. After 028, a gateway with another `REDACTION_HMAC_KEY` created a second run for the same key. | The earlier run is found among the rows under the pair, whatever their tag, and counts only if its first `proposed` event verifies ([Junk under an idempotency key](#junk-under-an-idempotency-key)). Requests for one (actor, key) are serialised by a transaction lock on every instance. The tag (`idem_tag`, an HMAC under `REDACTION_HMAC_KEY`) keeps rows unique, and is a short cut when there are more than 100 rows: a row with the gateway's tag but no verified proposal is refused (`idempotency_tag_taken`). |
| `action_runs` | `created_at`, `updated_at`, `ttl_expires_at` | Any value: rows dated 1970 sorted first in the queue, 3000 topped History and kept an agent over its per-10-minute run limit for good, TTLs ran for years. | The database sets `created_at` (029), refuses `updated_at` ahead of its clock and a TTL more than 7 days ahead. |
| `audit_events` | `seq_no` | Append only at head + 1 (026); nothing to pre-occupy. | Unchanged. |
| `audit_events` | one `execution_claimed` per run (partial unique index) | A junk claim made the genuine claim fail; the run failed, not executed. | One per (run, `claim_tag`), the tag an HMAC under the audit key of the run's proposal. Only a verified claim counts as a replay. |
| `tool_catalogs` | `version` (primary key) | A forged copy stored first kept the genuine catalog out. | One row per (version, content); INSERT on `version` and `content` only (not `created_at`). Other content under the gateway's version is reported. |
| `circuit_breaker` | `tool_name` | The gateway upserts (`ON CONFLICT DO UPDATE`): a row taken first doesn't block its write. | Unchanged; the values are bounded since 030. |
| `rate_cap` | `(actor_id, tool_name, window_start)` | Upserted the same way. | Unchanged; the values are bounded since 030. |
| `quorum_votes` | `id` (UUID), `(action_run_id, approver_id)` | `ON CONFLICT DO NOTHING`, and the table is never read for a decision (verified `quorum_vote` events are). | Unchanged. |

The login can't insert into `identities`, `audit_chain_head`, `audit_binding_cutoff`,
`retention_policy`, `receipt_legacy_cutoff` or `audit_key_registry`.

### While they are connected

Each item below ends when their sessions are ended (`rotate-app-login` above).

- **Holding the chain head lock.** Calling `audit_lock_head()` in an open transaction makes
  every audit write wait, and then time out (`lock_timeout`). List the sessions involved with
  `SELECT pid, usename, state, wait_event_type, xact_start FROM pg_stat_activity WHERE pid IN (SELECT pid FROM pg_locks WHERE relation = 'audit_chain_head'::regclass) ORDER BY xact_start;`
  The holder is the oldest one that isn't waiting on a `Lock`. End it with `pg_terminate_backend(pid)`.
- **Row and advisory locks** on runs, the breaker or the idempotency-mismatch cap: the same
  query against `pg_locks` without the relation filter.
- **Using up connections.** Set a cap the gateway's pools fit under:
  `ALTER ROLE agentgate_app CONNECTION LIMIT <n>;`.
- **Ending the gateway's own sessions** (`pg_terminate_backend` works within the same role).
  The gateway reconnects (see [Database outages](#database-outages)).
- **Changing its own session defaults mid-run.** New connections pick them up until
  `rotate-app-login` and the restart.
- **Filling the disk** with junk rows. Watch the database size, and see the table above.
- **Flooding the run tables.** Junk rows slow the run lists, the executor and the sweeper (measured in [Junk rows in the run lists](#junk-rows-in-the-run-lists)), but genuine
  runs are still listed on page 1, executed and expired. Rows naming an agent count towards that
  agent's limit of runs per 10 minutes, so it can be refused (`429`) for up to 10 minutes after
  they are cut off.

### Junk rows in the run lists

`GET /runs` (the queue and History) walks a list's rows in order and keeps only runs with a
verified proposal. Rows without one are hidden and counted: `unverified_hidden` (with
`unverified_hidden_exact: false` when it is a lower bound). `unverified_unchecked` is how many of
the counted rows the gateway hasn't told apart yet: neither hidden nor listed. The UI shows the
hidden count in a red banner and the unchecked one in a note below it. `?include_unverified=true` lists every row as before, the unverified ones marked
`verified: false`.

Each gateway instance remembers which runs it has checked, so a row is checked once. Per request
at most 20,000 runs are checked for the first time (`RUNS_CHECK_BUDGET`). If that runs out before
a page is full, the page stops early (`scan_stopped_early: true`): the UI says so and offers
**Check more rows**, which continues from `next_cursor`, and the sidebar shows `N+`. The hidden
count is kept for 10 seconds per instance, so many approvers polling share it.

The pending queue (`?state=pending_approval`) and `?state=outcome_unknown`, the executor and the
sweeper don't walk: they are served from the run index (below), so junk rows don't push genuine
runs off page 1 or out of reach, however many there are. History (every other list) and
`?include_unverified=true` work as described here. The table below was measured before the run
index; its queue, executor and sweeper rows now hold only for History.

Measured on a 4-core laptop, Postgres 16 in Docker (tmpfs), one gateway instance, built
gateway (`dist/`). Times are wall-clock from the test client.

| Scenario | Without junk | With junk |
| --- | --- | --- |
| Queue page 1, 5 approvers polling every 15 s (110k junk pending rows, half with a junk `proposed` event) | 20k genuine pending rows: p50 25 ms, p95 78 ms | p50 336 ms, p95 373 ms; the genuine run on page 1 in 50 of 50 polls, no errors |
| Queue page 1, first request after a restart | 20k genuine: 769 ms | stops early after 20,000 checks (829 ms); **Check more rows** 5 times, 2.6 s in all, to reach the genuine run; after that every poll is warm |
| CPU while polling (one core = 100 %) | gateway 1.9 %, Postgres 7.2 % | gateway 13.5 % (4.8 % idle), Postgres 23.9 % (19.4 % idle, mostly autovacuum after the inserts): about 280 ms gateway and 140 ms Postgres CPU per request |
| History page 1 (10k junk rejected rows) | 35 ms cold, 8 ms warm | 452 ms cold, 49 ms warm (p50); genuine runs on page 1, count exact |
| Executor: approval to execution (10k junk approved/executing rows) | 494 ms (first poll after start 578 ms) | 554 ms (first poll after start 824 ms); no junk run claimed, failed or written to |
| Sweeper: TTL to `expired` (10k junk pending rows past their TTL), sweep every 1 s | 264 ms | 557 ms; no junk run expired or written to |
| Slack: proposal to notification, button to `approved` | 106 ms, 16 ms | 72 ms, 15 ms (Slack only handles runs the gateway made) |
| `?include_unverified=true` page 1 (110k junk) | | 78 ms, genuine run not on page 1 (as before 029) |

Each instance keeps its verdicts in memory, bounded at 500,000 runs in two halves: when the newer
half is full the older one is dropped, so a long walk never forgets every verdict at once. A
restarted instance pays the first-request cost again. Each check reads one event per run, the
run's first `proposed` event, however many junk `proposed` events name it. The hidden count shown is exact when the page walk saw the whole
list, otherwise it is kept for 10 seconds and may be a lower bound (`N+` in the sidebar).

Junk audit events on a genuine run are a different matter: they can't be removed (the chain is
append-only), and every read of that run loads and checks them. Alert lines are capped (at most
5 per read, plus one count), but the time is not: with 100k junk `quorum_vote` events on one run
its approval screen took 1.9–2.0 s per read; with 300k, 5.5–5.8 s, a rejection 5.7 s and its
evidence export 18.4 s (all still succeeded). Only runs that existed while the login was
compromised can be affected; new runs are not. This is open: see
[Open before any pilot](#open-before-any-pilot).

### The run index

Each gateway instance keeps the genuine runs in a working state (`proposed`, `pending_approval`,
`approved`, `executing`, `outcome_unknown`) in memory, with hints from their rows (state, claimed,
created/updated/TTL times to the microsecond). It serves:

| Path | Before | Now |
| --- | --- | --- |
| Executor (approved runs, unclaimed executing runs) | walk, at most 200,000 rows per state | index |
| Sweeper: expiry, never claimed, stale executing | walk, at most 200,000 rows | index |
| `GET /runs?state=pending_approval`, `?state=outcome_unknown` (one state, without `include_unverified`) | page walk | index |
| History (every other list), its hidden count | page walk | page walk (unchanged) |
| `?include_unverified=true` | rows as stored | unchanged |
| `recover-runs` | its own check of every row | unchanged |

**Only a hint.** A path sends SQL the few ids whose hints match; SQL selects them by the row's
`current_state` and its filters (TTL, claim, age), and each run is proved in full from its audit
events before anything is done. A row the login moved is handled by its row state, as with the
walk, once a row read has seen the move (at most one refresh later).

**Where the entries come from.**

- **Build**, at startup: the chain head is read first, then every row in a working state, by
  state and id, in batches; the genuine ones (first `proposed` event verifies) are added. Then
  the follower starts at that head. While one batch is checked, the next one's rows, and where
  their events are, are read: one batch ahead at most, on a second connection, without loading an
  event or taking any of the [byte budget](#memory). Stopping, a failure (tried again after 5 s)
  and a rebuild wait for that read before anything else runs.
- **Follow**: audit events after the head, by `seq_no`, in bounded steps (20,000 seqs, loaded
  within the [byte budget](#memory), about 400 ms per round, every 250 ms). Each event's HMAC is
  checked: a `proposed` event adds its run if genuine; `escalated`, `approved`, `executing`,
  `execution_claimed` and `outcome_unknown` update the state hint; `executed`, `failed`,
  `blocked`, `rejected` and `expired` remove the run (`src/runIndex/classify.ts` lists every
  event type). A backlog of junk events is worked through a step at a time; the entries held
  keep being served meanwhile.
- **This instance's own changes** apply at the next poll, whatever the follower's backlog (each
  is confirmed against the stored event first; a rolled-back one is never applied).
- **Refresh**: every `RUN_INDEX_REFRESH_MS` (default 5 s) the rows of all entries are read again
  (1,000 ids per query, one pass at a time), so another instance's change shows within one
  refresh. A row read never overwrites a hint that changed after the read began. On failure the
  hints are kept, a warning is logged, and `/ready` says `refresh_failing`.
- **Reconcile**: a slow pass over the working rows (2,000 per second) adds genuine runs the index
  lacks, and removes an entry only when its row no longer exists or a verified finishing event
  for it exists, never because of the row's state.
- **Rewind**: each follow step compares the stored hash at the follower's position. If the
  database was restored to an earlier point, the index is rebuilt from the rows, keeping the
  entries already held meanwhile (`state: rebuilding`).

**Until the first build is done** (`state: building`), the executor and the sweeper use the ids
found so far *plus* the walk, as before; the queue shows both merged, with `incomplete: true`, and
the UI says the list may be incomplete. During a rebuild the old entries and the new ones are
used together; nothing falls back to the walk.

**The queue response** adds `incomplete` (the list may be missing runs: the index is still being
built, or rows changed under the page faster than its re-reads; `next_cursor` is then never
null) and `run_index: { state, behind }` (`behind`: the follower hasn't reached the chain head).

**The hidden count** (`src/runIndex/hidden.ts`) describes one moment. The index's entries and the
last event it followed (the watermark) are captured together; one SQL statement then reads the
state's rows, the chain head, the stored hash at the watermark, and the runs proposed in the
10,000 events after it. Each row counted is

- genuine, if it is an entry or its proposal was verified before;
- hidden, if its proposal check failed; or, when those events account for every proposal up to the
  chain head, if it is no entry and was not proposed in them (the index would hold it otherwise);
- unchecked, otherwise. A genuine run the index hasn't reached is never reported as hidden.

If the index is still being built, is more than 10,000 events behind, or its watermark is not in
the database any more (a restore; the response then says `rebuilding` at once), only a failed
check makes a row hidden. Unchecked rows are checked, the most recently proposed first, at most
1,000 runs and 32 MiB of events per count; the rest stay in `unverified_unchecked` until the next
one. `unverified_hidden_exact` is true when every row in the state was counted and none is
unchecked. It says nothing about the page: that is `incomplete`.

Rows are counted only up to (entries hinted to the state + 10,000), so a request costs the same
however many junk rows there are: at that cap the count is a lower bound (`"10000+"` in the UI).
The finished answer is kept 10 seconds per instance and state, and concurrent requests share one
computation.

**`/ready`** stays 200 whatever the index does, and adds `run_index` (`building`, `rebuilding`,
`ready`) and `run_index_problem` (`refresh_failing`, `over_limit`, or `null`). The UI's gateway
status card shows them.

**Settings.**

| Variable | Default | Meaning |
| --- | --- | --- |
| `RUN_INDEX_REFRESH_MS` | `5000` (1000–3600000) | How often every entry's row is read again: the longest another instance's change takes to reach this one's hints. |
| `RUN_INDEX_WARN_ENTRIES` | `100000` | Above this many entries the gateway logs `run_index_over_limit` (at most every 10 minutes) and `/ready` says `over_limit`. Nothing is dropped. |

**Memory and time.** See [Run index load test](#run-index-load-test). Entries are genuine
working runs only; junk rows cost nothing in memory.

**Two or more instances.** Each builds and keeps its own index. A change made by one shows on the
others within one refresh (or sooner, when their follower reaches it).

### Planner statistics

**Run `ANALYZE` as the owner after a restore and after a large flood** (`psql "$DATABASE_ADMIN_URL"
-c 'ANALYZE'`; seconds, no lock that stops the gateway). A restored database has no column
statistics, and a flood leaves the old ones behind until autovacuum gets to the table. It helps every
query, but the gateway must not depend on it. The queries that page, count or look up runs
(`action_runs`), and those that read audit events (`audit_events`) for the hidden count, the
follower, the proposal checks, the run views and exports, don't, except for one check of the run
index while the log is small (below):

- Queries that page or count runs by state or time (index build and reconcile, the walks, the run
  lists and their hidden counts, `recover-runs`' pass, the expired-output and retention purges) go through
  `src/db/orderedScan.ts`: a transaction with `enable_seqscan`, `enable_bitmapscan`, `enable_sort`
  and `jit` off (`SET LOCAL`), so only an index that already gives the order is used. Without
  this, PostgreSQL expected 375 rows where there were 1,010,000, and read and sorted every
  remaining row for each batch (Bitmap Heap Scan through `action_runs_state_id`, then Sort).
- The executor's claim and the sweeper's picks are given run ids, and look them up by id only: with
  old statistics PostgreSQL preferred to read the whole state through one of its indexes. The run's
  state and every other condition are still checked by the statement that locks the row, again on
  its newest version (`test/pickRaces.integration.test.ts`).
- Audit events are found by `seq_no` (a list, or a bounded range) or by run. The hidden count looks
  for the runs proposed in a range of `seq_no`, and names the event type in a form no index serves
  (`(event_type || '') = 'proposed'`). With the plain condition and no column statistics (a restore,
  or never analyzed) PostgreSQL used `audit_events_proposed_idem`, where `seq_no` comes last, and
  read every `proposed` event there is, at every count.
- A run's first `proposed` event is found by asking for the next entry after (run, type, 0), in the
  order of all three columns, which only `audit_events_run_type_seq` has. Asked for in the order of
  `seq_no` alone, PostgreSQL read the log from its start once one run had most of the `proposed`
  events, with statistics that were right. The settings above don't prevent that: the primary key
  gives that order too.
- The idempotency lookup reads the rows under (actor, key) in the order of `action_runs_idempotency`,
  through `src/db/orderedScan.ts`. No query uses the index `audit_events_proposed_idem` (029) any more.
- An evidence export finds its runs' events with one lookup per run, kept apart (`OFFSET 0`) and with
  `jit` off. Merged into a join, or as one list of runs, PostgreSQL read the whole log for 100 runs
  when it had no column statistics: 317 ms at 1.2M events, where the separate lookups take 1 ms.
- `test/scanPlans.integration.test.ts` runs each of these paths and checks the plan of every
  `action_runs` and `audit_events` query it sends, with no statistics, none for the columns (a
  restore), stale ones (from before a flood) and fresh ones. A new query over either table belongs
  in it. It exports 1, 100 and 500 runs, and checks 100 entries for finished runs, so it doesn't
  cover the check below.

**One check still depends on them, and only while the log is small (open).** The run index's check
for finished runs (1,000 entries a second) reads the whole log without column statistics: at most
50 ms, up to about 200,000 events. Above that it uses the index by run, so a flood doesn't make it
slower.

**The retention purge** (every sweep, 5 s by default) reads only the finished runs whose deletion date
has passed, through an index of its own (`action_runs_retention_due`, migration 033). Runs that are
due but still inside the database's minimum retention are passed over in the index and don't hold up
the others. With 1M finished runs and none due, the lookup went from 199 ms to 0.1 ms.

### Run index load test

`npm run test:load` (in `packages/gateway`) needs its own throwaway, disk-backed database in
`LOAD_DATABASE_URL`, with the same refusals as the integration tests (name ending in `_test`,
the throwaway marker, not the database any other URL names). It writes 10k genuine runs, 1M junk
pending rows and 1M junk `proposed` events, then 90k more genuine runs, and takes about an hour.
`LOAD_GENUINE`, `LOAD_JUNK`, `LOAD_SKIP_100K=1` and `LOAD_REPORT=<file>` change it.
One step at a time, with `LOAD_PHASE`:

- `seed` writes the data and stops. It has stale statistics: `action_runs` is analyzed with 50k
  finished runs (`LOAD_BACKGROUND`) and 100 pending ones, then filled with autovacuum off.
  `LOAD_ANALYZE=1` analyzes it before a phase measures.
- `startup` (with `LOAD_STARTUP_LABEL`) measures startup on that data without writing runs or events,
  e.g. once after restarting the database (cold) and once more (warm). After a restart the system
  still has the files in its cache; to read from the disk, drop them while the database is stopped:
  `find <data> -type f -size +0 -exec dd if={} iflag=nocache count=0 \;`.
- `queue` measures the idle executor, the queue, and the time from an approval to the connector's
  call. The queue's target is for requests that each count hidden rows afresh; it is also reported
  with the count's 10 s cache left on. `LOAD_VACUUM=1` vacuums first,
  `LOAD_LIVE_FLOOD=1` adds approvals while junk approved runs are being written.
- `recover` runs `recover-runs`, which removes the flood.

Measured on a 4-core, 8 GB laptop, PostgreSQL 16.16 in Docker on a volume (disk), shared_buffers
512 MB, the test process outside the container. Three database container limits: none, 2 CPUs
with 2 GB RAM, and 2 CPUs with 4 GB RAM (no extra swap in either). Queue times are wall-clock per
request, each with a cold hidden count (the 10 s cache cleared). With 1M junk the tables were
1.57 GB (`action_runs`) and 1.12 GB (`audit_events`).

| Measure | Target | No limit | 2 CPUs, 2 GB | 2 CPUs, 4 GB |
| --- | --- | --- | --- | --- |
| Startup, 10k genuine runs, no junk | ≤ 10 s | 0.74–0.78 s | 0.73 s | |
| Startup, plus 1M junk rows and 1M junk events | ≤ 90 s | 64.6–74.8 s (before the read-ahead) | **374 s (missed)**, before the scan fix; not measured again | 65–70 s (15 of 15 met, see below); before the read-ahead 76–97 s (**3 of 6 missed**); before the scan fix, without statistics, 391 and 399 s |
| Follow 1M junk `proposed` events | ≤ 75 s | 64.4–67.1 s | 62.1 s | |
| Memory per 100k entries | ≤ 25 MB | 21.5–23.3 MB | 23.2 MB | |
| Idle executor poll, 10k indexed | p95 ≤ 5 ms | p95 0.08–0.12 ms | p95 0.15 ms | |
| Queue page 1, 10k indexed, flooded rows not yet vacuumed | p95 ≤ 100 ms | p50 16.7, p95 54.0 ms | p50 55.9, p95 84.6 ms | see below |
| Queue page 1, 10k indexed, after VACUUM | p95 ≤ 100 ms | p50 13.1–14.2, p95 20.9–41.4 ms | p50 13.5, p95 21.2 ms | see below |
| `recover-runs` dry run, 1M junk rows | ≤ 5 min | 2 min 41 s – 4 min 44 s | 4 min 17 s | |
| `recover-runs --apply`, 1M junk rows | ≤ 10 min | 2 min 38 s – 4 min 49 s | 4 min 28 s | |
| Migration 032, 1.02M audit events (1.1 GB) | reported | 37–41 s | 37.8 s | |
| Idle executor poll, 100k indexed | reported | p95 0.82 ms | p95 0.80 ms | |
| Queue page 1, 100k indexed | reported | p50 78, p95 197 ms | p50 64, p95 145 ms | |

The 374 s at 2 GB is probably the missing statistics too, not a lack of memory: that run didn't
record its row scan.

**Startup meets its target with about 20 s to spare**, since the build reads the next batch's rows
while it checks one (see [The run index](#the-run-index)). Measured at 2 CPUs and 4 GB, on copies of
one set of data (1M junk rows and events, 50k finished rows), each run started with the laptop 99%
idle and at most 52 °C:

| Startup, three runs each | Stale statistics | After `ANALYZE` |
| --- | --- | --- |
| Cold: database restarted, its files dropped from the system's file cache | 68.2, 65.7, 66.5 s | 69.9, 68.7, 68.4 s |
| Database restarted, its files still in the system's file cache | 67.9, 64.7, 65.6 s | |
| Warm: right after another startup | 64.6, 65.1, 67.8 s | 66.8, 67.7, 65.3 s |

Where the time goes (`run_index_built` log line):

| Step | Cold (6 runs) | Warm (6 runs) |
| --- | --- | --- |
| Loading the 1.01M first `proposed` events (`event_load_ms`) | 23.5–24.0 s | 23.8–24.4 s |
| Checking their HMACs (`event_verify_ms`) | 33.2–35.9 s | 32.7–35.8 s |
| Waiting for the next batch (`fetch_wait_ms`) | 7.3–10.6 s | 6.0–6.3 s |
| Whole build (`duration_ms`) | 65.7–69.9 s | 64.6–67.8 s |
| During the checks: reading 1.01M working rows (`row_scan_ms`) | 37.0–40.7 s | 36.2–38.7 s |
| During the checks: locating those events (`event_locate_ms`) | 25.3–27.4 s | 25.3–28.0 s |
| Database: read from the system, and its read time | 1.3–1.7 GB, 2.0–5.3 s | 1.4–1.7 GB, 0.6–0.8 s |

Loading, checking and waiting follow one another and make up nearly all of the build. Checking
HMACs is work for one CPU core of the gateway, so a slower or hotter core makes startup longer. Each
startup began with no cached verdicts, as a restarted gateway does.

Before the read-ahead, as much data took 83–97 s cold and 76–91 s warm. Part of that difference is
the laptop: those runs didn't wait for it to cool down, and the HMACs alone took 38–42 s.

The queue and the executor in the same measurement:

| Queue page 1, 10k indexed, p50 / p95 | Every request counts hidden rows afresh (target: p95 ≤ 100 ms) | The count's 10 s cache left on |
| --- | --- | --- |
| Stale statistics, not vacuumed | 35 / 58 ms | 11 / 25 ms |
| Stale statistics, after VACUUM | 31 / 63 ms | 11 / 15 ms |
| After `ANALYZE`, not vacuumed | 34 / 73 ms | 11 / 28 ms |
| After `ANALYZE`, after VACUUM | 31 / 52 ms | 11 / 15 ms |

- With the cache left on, it was filled before the 100 requests and outlasted them (they take about a
  second). In the gateway the first request for a state after 10 s counts afresh, and takes as long as
  in the first column.
- Counting afresh reads up to 20,000 ids to tell the rows apart: 19–23 ms (p50), where the plain count
  took 2.3 ms after VACUUM.
- The earlier runs, which didn't wait for the laptop to cool down, had a p95 of 39–103 ms and missed the
  target twice (103 ms, stale statistics), with nearly the same queue code. So a busy or hot machine can
  still miss it when every request counts afresh.
- Idle executor poll: p95 0.08–0.17 ms. Approval to the connector's call: p50 and p95 2.0 s (the
  executor polls every 2 s); while junk approved runs are being written, p50 2.3–2.7 s, p95 3.6–3.8 s.
- `recover-runs` with 1.05M junk rows (measured before the read-ahead, which it doesn't use): dry run
  95 s, `--apply` 109 s.

Where a queue request's time goes (gateway's own time, p50 / p95, ms):

| Step | 10k, not vacuumed | 10k, vacuumed | 100k |
| --- | --- | --- | --- |
| *No limit:* | | | |
| Hidden count (capped at hinted + 10,000) | 5.1 / 14.9 | 2.3 / 6.0 | 31.1 / 71.7 |
| In-memory sort (first page among all entries) | 2.7 / 5.6 | 2.7 / 4.0 | 31.3 / 36.8 |
| Reading the page's rows | 1.6 / 5.5 | 1.6 / 4.8 | 2.7 / 31.6 |
| Proving the page's runs | 4.4 / 7.7 | 4.3 / 6.8 | 4.7 / 8.6 |
| Whole request in the gateway | 14.2 / 35.0 | 11.1 / 29.0 | 74.9 / 155.5 |
| *2 CPUs, 2 GB:* | | | |
| Hidden count | 40.7 / 58.5 | 2.3 / 4.1 | 28.0 / 57.1 |
| In-memory sort | 2.7 / 6.3 | 2.7 / 5.6 | 26.0 / 29.8 |
| Reading the page's rows | 1.8 / 2.7 | 1.6 / 2.3 | 2.3 / 9.9 |
| Proving the page's runs | 5.0 / 7.8 | 4.2 / 6.4 | 4.4 / 11.0 |
| Whole request in the gateway | 53.4 / 72.8 | 11.0 / 17.0 | 61.8 / 116.3 |

Before the cap, the count over every pending row took 45–80 ms after VACUUM and 200–1300 ms
before it, and the queue missed its target (p95 169 ms at 10k).

### Memory

The database login can append audit events of up to 16 MiB each, and events can't be deleted. So
every path that reads events works in bounded memory however many there are, and none refuses
because there is too much: it locates the events first (`seq_no` and size), loads them in groups,
verifies each group and keeps only what it needs (`src/audit/eventReads.ts`).

One **byte budget** covers the whole process (`src/db/byteBudget.ts`): all event loads in flight,
and loads of stored results, payloads and old receipts for exports and repair, hold at most
16 MiB of row text together, so concurrent requests can't add up. Loads inside a transaction and
the executor's go first; the others still get turns. At most three loads from the pool wait with a
connection in hand. Requests over large junk therefore queue behind each other and get slower;
they don't run out of memory.

A `GET` whose client has gone (it closed the connection, or a proxy in between timed out) gives up
its place: it leaves the queue, loads nothing more, and the next request moves up. Everything that
writes or is shared goes on without its client: every `POST`, the detail view (it records
`detail_viewed`), the executor, the sweeper, the run index, and a hidden count that other requests
wait for too. A query already sent to the database is not cancelled.

16 MiB of text can take 20 times that once parsed: an array of 4 million empty objects needs
about 320 MB of heap for the moment it is checked. **Give the gateway and the command-line tools
at least 384 MB of JavaScript heap** (`node --max-old-space-size=384`; Node's default is usually
far more, but a container with little memory lowers it).

**Heap test.** Each path runs in a process of its own with a 384 MB heap, over junk that includes
the worst shapes once parsed (millions of empty objects, small objects and keys) as well as long
strings. A small version (6 events of 16 MiB) is part of the integration suite, about 4 minutes.
`npm run test:heap` stores 2 GiB and takes about 25 minutes; it needs its own throwaway,
disk-backed database in `HEAP_DATABASE_URL`, with the same refusals as the load test.

Measured over 2 GiB (128 events), 4-core laptop, database container capped at 2 CPUs and 2 GB,
on a disk volume. The peak is the largest heap seen at a garbage collection; V8 collects late, so
it sits near the limit without the path needing that much.

| Path | Peak heap (limit 384 MB) | Time |
| --- | --- | --- |
| Run index: build, follow, one full reconcile | 362 MB | 146 s |
| Queue and history lists (index start included) | 365 MB | 60 s |
| `GET /audit`, every page | 349 MB | 70 s |
| `verify-chain` | 365 MB | 36 s |
| Every event loaded and verified | 362 MB | 60 s |
| `register-audit-keys` | 352 MB | 4 s |
| Idempotent replay (measured while it still read junk events) | 365 MB | 8 s |
| Audit append after a 16 MiB event | 60 MB | 0.3 s |
| Receipt repair | 298 MB | 18 s |
| Agent evidence export | 364 MB | 81 s |
| Executor | 299 MB | 4 s |
| Expiry sweeper | 15 MB | 0.1 s |
| `recover-runs`, dry run and apply | 361 MB | 31 s |
| 14 requests at once (lists, audit log, exports, replays, full walks), with the index and the executor | 366 MB | 815 s |

In the last one the approved run was executed after 44 s, but the slowest list answered after
7 minutes and the slowest export after 13.5: requests over gigabytes of junk wait for each other,
and a client or proxy with a shorter timeout gives up first. Run large exports one at a time.

**The database needs memory too.** Parsing one 16 MiB value of empty objects costs the PostgreSQL
backend about 2 GB for a moment (a 3 GB container was killed for it; PostgreSQL restarted and
recovered). Someone with the gateway's database login can do that at will: it interrupts service
until the login is rotated and their sessions ended, and loses nothing. Reading such a value back
is cheap.

`recover-runs` keeps the junk set in a temporary table of its own session, not in memory: the
database owner's role needs the `TEMP` privilege on the database (an owner has it), and the
command can't run against a read-only replica, even as a dry run.

### Evidence exports over unverified data

Junk never refuses an export, and nothing is dropped silently:

- **Events naming a run that don't verify** are counted in that run's `unverified_events`:
  `count`, `unknown_key_id` (under an audit key id this gateway doesn't hold, so they may be
  genuine events whose key is missing from `AUDIT_HMAC_KEYS`) and the first 20 `seq_nos`. Those
  past the run's window are counted, but not in `audit_events`.
- **A run's window** (`audit_events`) starts one event before its first verified event. It ends at
  its last verified *proof* event: a state change, a quorum vote, a binding-hash mismatch on
  approval, or an execution claim. Any other event naming the run, verified or not (a detail view, a
  failed receipt write, the record of an export, junk), is in the window only up to 20 seqs after
  that one. One such event on an old run would otherwise make its bundle span the whole chain since.
  Bundles from before this rule, whose windows can be longer, verify as before.
- **Unverified events inside a window** stay in it, marked `unverified`, so the chain links can be
  checked offline. Their `meta` is carried up to 1 MiB per bundle; after that it is left out, with
  `meta_omitted: true` and `meta_omitted_reason: "unverified_budget"`.
- **Runs left out of an agent export** are counted in the bundle's `excluded_runs`:
  `unverified_proposal` (no verified first `proposed` event), of those `unknown_key_id`, and
  `unproven` (the proposal verifies, the rest doesn't prove the run). The first 20 under an
  unknown key id are named in `unknown_key_correlation_ids`; the others are not (the gateway's
  log names the first ones by run id: `run_unverified_skipped`, `run_unproven`). If every run was left out,
  the answer is a 404 that carries the same `excluded_runs`. The 500-run limit counts runs with a
  verified proposal only.

`verify-evidence` reports both (a warning on stderr, `unverified_events` and `excluded_runs` in
its output). An unknown key id is worth following up: put the missing key back in the ring and
export again. `excluded_runs` is covered by the bundle signature and present only when runs were
left out: a `verify-evidence` from before this change reports `BUNDLE_SIG_INVALID` for such a
bundle, so verify with the current version.

The bundle itself is still built in memory and holds every event of each run's window and every
verified result, so its size grows with them (see E2 below).

**Size limit of an agent export.** Each run carries every event in its window, other runs' included, so
events inside several runs' windows are repeated. An export of more than one run whose windows hold
more than 100,000 events together is refused with `400 EXPORT_TOO_LARGE`, before any of them is
loaded, and no `evidence_exported` event is written. Narrow the time window or export the runs one by
one (`GET /actions/<correlation id>/evidence`): a single run is never refused for its size.

The runs that can still reach the limit are those that were open for long while much else happened,
or during a flood of junk events: their windows hold all of it, and several such runs repeat it.
Exporting runs again adds at most the 20 events after each run's last proof event.

**Later records of a run.** Every export is recorded as an `evidence_exported` event on each run in
it. Those records stay in the audit log (`GET /audit`), but a later bundle of the run doesn't carry
them, except the ones within 20 seqs of its last proof event. The same goes for other events that
name a run long after it ended, such as an `idempotency_mismatch` when an agent reuses an old key.

### Open before any pilot

These are known and not fixed yet. All of them must be closed before any pilot, each as its own
round.

- **Streaming evidence format (v2, "E2").** Format v1 must contain every event between a run's
  first and last proof event, because it is verified by following the chain links, and it is one JSON
  document signed as a whole. An attacker who appends events while a run is open makes that run's
  bundle larger for good (about 0.5 kB per junk event), and the gateway holds it all while it
  signs. v2 has to be written and verified as a stream, with a bounded amount in memory. Until
  then an export of a run with millions of junk events in its window can fail for lack of memory, and
  an agent export over 100,000 events is refused ([above](#evidence-exports-over-unverified-data)).

- **Junk audit events on a genuine run.** Every read of the run loads and checks every junk event
  of a proof type that names it. Events can't be deleted, so this stays after the attacker is cut
  off: rotating the login ends the flood, not the slowness. Measured above: 300k small junk
  events on one run make its reads take 5.5 s and its evidence export 18 s. With 2 GiB of
  worst-case junk events aimed at genuine runs and 14 requests at once, the slowest list took
  **7 minutes** and the slowest export **13.5 minutes** ([Memory](#memory)). They finish, with the
  right answer, but later than a browser or proxy usually waits. The same goes for junk
  `identity_created` and `identity_disabled` events naming an approver (`IDENTITY_TABLE_MODE=db`):
  100,000 of them make each check of that approver's decisions take 2.8 s. Both get the same fix.

The designs are in [docs/design/junk-and-e2.md](design/junk-and-e2.md). The third item, junk under an
idempotency key, is fixed:

### Junk under an idempotency key

The gateway looks for an agent's earlier run among the run rows under (actor, key), then checks each
run's first `proposed` event. Events without a row are never read.

| Under one (actor, key) | Before | Now |
| --- | --- | --- |
| 300,000 junk events, a new proposal | 15.7 s | p50 10.5 ms, p95 15.0 ms |
| 300,000 junk events, a repeat of a genuine request | 15.8 s | p50 4.3 ms, p95 5.1 ms |
| One junk event naming a retired audit key id | `409` for good | no effect |
| 100,000 junk rows and a genuine run, the lookup alone | 5.3 s | p50 2.3 ms, p95 2.6 ms |
| 100,000 junk rows, no genuine run, the lookup alone | 5.8 s, then 5.4 s each time | 6.9 s the first time, then 0.35 s |
| After `recover-runs --apply`, a new proposal | 5.3 s (the events stay) | p50 15.7 ms, p95 16.7 ms |

Measured on a 4-core laptop, database container capped at 2 CPUs and 3 GB, data in memory
(`test/idempotencyLookup.integration.test.ts`).

- **Junk rows cost time until they are removed.** The first lookup after a restart checks each one,
  later ones remember the answer. `recover-runs --apply` removes them.
- **`409 AUDIT_PROOF_FAILED` with `audit_key_missing` in the log** means that a row under the key names
  a registered audit key id this gateway doesn't have. If the gateway was started before a rotation,
  restart it with the full ring. If the id is retired, the row is junk, or a genuine run whose key you
  gave up: `recover-runs` reports it under `junkUnderRetiredKey`.

### Junk and the per-agent limits

Each request counts what the agent did recently: its runs (flood guard and grind cap, 10 minutes), its
`escalated` events (escalation cap, 5 minutes) and, on a key reused with another payload, its
`idempotency_mismatch` events (5 minutes). The counts don't check HMACs, so junk naming the agent counts too.

| One agent, whole request | Before | Now |
| --- | --- | --- |
| No history | p50 9.9 ms | p50 9.9 ms |
| 100,000 old runs and 300,000 old `escalated` events, a read | p50 107 ms | p50 9.8 ms |
| The same, a write | p50 162 ms | p50 9.8 ms |

Measured on a 4-core laptop, database container capped at 2 CPUs and 3 GB, data in memory. Rows read are
checked in `test/limitWindows.integration.test.ts`.

- **Old rows and events cost nothing**, genuine or junk: only the window is read, through an index.
- **Junk dated inside a window still has an effect, and it ends by itself.** It can use up the agent's
  limits, so the agent is refused (`429`, `BLOCKED_ESCALATION_CAP`, `BLOCKED_IDEMPOTENCY_GRIND`), and a
  reused key is answered as over the mismatch cap. That lasts until 10 minutes after the last junk run and
  5 minutes after the last junk event (at most 2 seconds more: the database accepts an event that far
  ahead). Runs can't be dated by the login, and backdating an event only makes it leave sooner.
- **Reading that junk is cheap.** Each count stops at its limit: 100,000 junk `escalated` events inside the
  window took 0.9 ms to check (34 ms before). On a table that was never analyzed, or for the grind cap
  when the junk runs are reads, a count can go through every row in the window, never beyond it.

### Runs the chain can't prove

Every decision (UI and Slack), the agent's status and result, the approval screens, the runs list,
the evidence export and the receipt API read a run from its HMAC-verified audit events. The run
row is only an index:

- **A run with no genuine proposal, or whose verified events don't form a legal lifecycle**, is
  not served or acted on. The API answers `409 AUDIT_PROOF_FAILED`, and the gateway logs
  `run_unproven` (`error`, `security: true`, with the failed `check`).
- **A row that differs from its chain** (state, approver, TTL, ...) is read with the chain's
  values, and logged once as `run_row_mismatch` with the `fields`. Approve and reject refuse it
  (`409 AUDIT_PROOF_FAILED`, or `PAYLOAD_INTEGRITY_FAILED` for the tool, payload hash, catalog
  version, proposer or idempotency key).
- **Failure details.** The failure event records the status code and an HMAC of the connector's
  message (the message itself stays out of the audit log). The result API serves the stored
  message only while it matches. Failures recorded before this version show a generic message.
- **Evidence.** `execution_result` is exported only while its hash matches the one in the
  verified `executed` event.

`GET /audit` and the History list are an index of what the tables hold, not a proof: use
`verify` and the evidence export for that.

### Upgrading to migration 033

Migration 033 adds an index on `action_runs` for the retention purge. It changes no data.

**Write lock.** A plain `CREATE INDEX` (migrations run in a transaction, so it can't be
`CONCURRENTLY`) blocks every write to `action_runs` until it commits: proposals, decisions,
executions and sweeps wait; reads go on. Measured: 0.45 s for 1M finished runs (30 MB of index),
with the table in memory on a database limited to 1.5 CPUs and 3 GB; on a disk that has to read the
table first it takes longer.

1. Back up the database. Stop every gateway instance.
2. `npm run migrate`.
3. Start the gateways.

A gateway of this version also works without 033, but every sweep then reads the finished runs as
before.

### Upgrading to migration 032

Migration 032 limits the size of what the database login can write: an audit event's variable
columns together (`audit_events.byte_size`, a stored column the database computes) to 16 MiB,
`action_runs.catalog_version`, `payload_key_id`, `result_key_id` and `quorum_votes.approver_id`,
`payload_hash` to 128 bytes, `payload_encrypted` to 4 MiB and `execution_result` to 16 MiB. The
largest event a gateway writes is about 3.3 MB. The checks are `NOT VALID`: rows already stored
are kept. The gateway reads an event over the limit without its large columns (it never verifies,
so it counts as junk), and reads the run columns above through size checks too.

**Downtime and disk.** Adding `byte_size` rewrites `audit_events` under an `ACCESS EXCLUSIVE`
lock: nothing can read or write the table until it commits, and it needs free disk space of up to
the table's size again (`SELECT pg_size_pretty(pg_total_relation_size('audit_events'))`). Stop
every gateway instance first; the gateway refuses to start until 032 is applied. Measured (disk,
4 cores): 37–41 s for 1.02M events (1.1 GB, 0.9 GB after the rewrite), also 37.8 s with the
database limited to 2 CPUs and 2 GB; expect it to grow in proportion to the table.

1. Back up the database. Stop every gateway instance.
2. `npm run migrate`. For each limited column it prints a line: `NOTICE` with 0 rows, or
   `WARNING: <table>.<column>: <n> row(s) over the limit of <bytes> bytes (kept ...)`. No values
   are printed.
3. Start the gateways.

**Rows over a limit.** Audit events over the limit are junk (no gateway writes one) and stay;
they are skipped. A run row with `catalog_version` or `payload_encrypted` over the limit was not
written by a gateway (those columns can't change after insert): remove it with `recover-runs`.
A **genuine** run can have an oversized `payload_key_id`, `result_key_id` or `execution_result`
only if the login changed it. Until it is repaired, nothing can finish it: every update of the
row is refused by the new checks (so the executor's attempt rolls back, is logged and is retried
at a later poll), and the connector is never called. To find and repair such runs, as the
database owner:

```sql
-- Runs with an oversized mutable column:
SELECT id, current_state FROM action_runs
 WHERE octet_length(payload_key_id) > 128 OR octet_length(result_key_id) > 128
    OR octet_length(execution_result::text) > 16777216;

-- Repair one: payload_key_id is set to the id given (the PAYLOAD_ACTIVE_KEY_ID in use when the
-- run was proposed); result_key_id with result_encrypted, and execution_result, are cleared
-- (the agent's result is lost; the executed event's hash still records it). Returns what it fixed.
SELECT repair_oversized_run_columns('<run id>', '<payload key id>');
```

After the repair the run continues normally (an approved run is executed). If the key id given
is wrong, decryption fails and the executor fails the run (`PAYLOAD_HASH_MISMATCH`); the
connector is not called.

### Upgrading to migration 031

Migration 031 adds a check value for each registered audit key id (below). Rows are kept, with
none: every gateway, and every CLI that uses the ring, refuses until the ids in its ring have one.

1. Back up the database. Stop every gateway instance.
2. `npm run build`, then `npm run migrate` with the gateway's ring (`AUDIT_HMAC_KEYS` /
   `AUDIT_HMAC_ACTIVE_KEY_ID`, or their `_FILE` mounts) in its environment. After the migrations
   it runs register-audit-keys from the build and prints `check value set: <ids>`. Without a
   build, or without the ring, it says so: then run `npm run register-audit-keys` with the ring.
   If it refuses, the migrations are applied but nothing about the keys has changed: read the
   message (below).
3. Start the gateways.

### Audit key check values

For each registered audit key id, `audit_key_registry.check_value` holds an HMAC under that key
of the fixed text `pactra-audit-key-check-v1`, a newline and the key id (migration 031). It
shows whether a ring holds the right value for the id, and nothing more about the key than an
event's HMAC already does. Only the database owner can write it; the gateway's login and the
verifier can read it.

- **Set by** `register-audit-keys` (and `migrate`, above), only once the *earliest* event under
  the id verifies with the ring's value, or the id has no events yet. A check value is never
  changed afterwards; a ring whose value doesn't give it is refused.
- **Checked by** the gateway at startup and by every CLI that uses the ring (`recover-runs`,
  `verify-chain`, `export-head`, `repair-receipts`, `manage-identity`). Each registered id in the
  ring must have a check value that its value gives. Otherwise they refuse, naming the id: "no
  check value ... run register-audit-keys", or "doesn't match its check value": a wrong key value
  for that id. Use the key that signed its events. Ids that aren't registered aren't checked:
  nothing trusts an event under one.
- **If register-audit-keys refuses** with "the earliest event under `<id>` does not verify",
  either the ring's value for `<id>` is wrong (fix the ring), or the database login appended junk
  under `<id>` before any gateway wrote under it: typically a new id added to the ring (rotation
  step 1) and not yet registered. **Owner override**, only for the second case and only for an
  id that isn't the active one: `npm run register-audit-keys -- --override-unverified <id>`. It
  sets the check value from the ring anyway and reports the id under `overridden`. If the value
  was in fact wrong, every genuine event under the id fails from then on; the check value then
  has to be removed by hand (`UPDATE audit_key_registry SET check_value = NULL WHERE key_id =
  '<id>'`, as the owner) before registering the right value.

### Database session settings

Some session settings change how stored rows are read: an audit event's HMAC covers its
`created_at`, read through the client's timestamp parser, so under `DateStyle` `'German, DMY'` or
`'SQL, DMY'` no stored event verifies (and events written meanwhile are stamped wrongly for
good). The gateway, every CLI and `migrate` therefore open every connection with startup options
that force `DateStyle=ISO, MDY`, `IntervalStyle=postgres`, `TimeZone=UTC`,
`client_encoding=UTF8`, `extra_float_digits=1`, `bytea_output=hex` and
`standard_conforming_strings=on` (`src/db/session.ts`). Startup options outrank `ALTER DATABASE
... SET` and `ALTER ROLE ... SET`, including a setting the gateway's own login gives itself while
the gateway runs. An `options` parameter in a database URL is kept, but the pins come after it
and win; `client_encoding` / `encoding` parameters in the URL are dropped.

**A direct database connection is required.** The gateway, every CLI and `migrate` send these
startup options, and PgBouncer with default settings rejects a connection that sends `options`
(`unsupported startup parameter: options`). Connect them straight to PostgreSQL, or to a pooler
that passes startup options through to the server.

Not pinned: `search_path` (the login can't create a schema or table to put on it, and a stored
role-level value is removed at gateway start) and superuser-only settings such as
`session_replication_role` (a non-superuser login that names one in its startup options is
refused). Don't set those for the gateway's login or the database.

### Upgrading to migration 030

Migration 030 bounds `circuit_breaker` and `rate_cap` (see
[What they can leave behind](#what-they-can-leave-behind-and-how-to-clear-it)) and keeps retired
audit key ids in the registry (`retired_at`). Rows already outside the new bounds are deleted;
the counts are printed as `NOTICE`s. Every other row is kept.

1. Stop every gateway instance.
2. `npm run migrate`.
3. Check `CIRCUIT_BREAKER_RESET_SECONDS`: it must now be at most 86400 (a day), and every instance
   should use the same value (a trip longer than an instance's own value is ignored by it).
4. Start the gateways.

A gateway with this change refuses to start before 030 (`apply migration 030`). An id retired
before 030 was deleted from the registry; it counts as never registered, as before.

Upgrades are tested from databases written at commit `e2ab222` (before migration 026) and later
only. On a database from an older gateway, run `recover-runs` (the dry run) after migrating and
read it carefully before trusting it or applying it (see
[Recovering from a compromised database login](#recovering-from-a-compromised-database-login)).

### Upgrading to migration 029

Migration 029 adds the audit key id registry (`audit_key_registry`, written by the owner only),
makes the database set `created_at` on new runs and bound their TTL and `updated_at`, and adds the
indexes the run lists, the executor, the sweeper and idempotency use. It keeps every row.

1. Stop every gateway instance.
2. `npm run migrate`. With `AUDIT_HMAC_KEYS` set in its environment (the gateway's ring), it also
   registers those key ids, and prints them (ids only). Otherwise run `npm run register-audit-keys`
   with the gateway's ring as the owner. The ring must hold every key that signed events you keep.
   A key left out is never registered, and the gateway doesn't ask for it, but `recover-runs` then
   counts its runs as junk that may be genuine (`junkUnderUnknownKey`): add it to the ring and run
   `register-audit-keys` again. Since migration 031 this also sets each id's check value
   ([Audit key check values](#audit-key-check-values)).
3. Start the gateways.

A gateway with this change refuses to start before 029 (`apply migration 029`), while no audit
key id is registered, if a registered id is missing from its `AUDIT_HMAC_KEYS`, or if its active
id isn't registered. The registry is filled from the gateway's ring, never from `audit_events`:
the login can append events under any made-up key id, and registering those would stop every
gateway.

### Rotating the audit key

An event under a key id that was never registered is junk. One under a registered id is checked
with that key, so a gateway must have every registered key in its ring:

1. Add the new key to `AUDIT_HMAC_KEYS` on every instance, keeping `AUDIT_HMAC_ACTIVE_KEY_ID` on
   the old one, and restart them.
2. `npm run register-audit-keys` as the owner, with that ring. It registers the new id and sets
   its check value (it has no events yet). If the login appended junk under the new id before this
   step, it refuses (see [Audit key check values](#audit-key-check-values) for the override).
3. Set `AUDIT_HMAC_ACTIVE_KEY_ID` to the new id on every instance and restart them.

Keep the old key in the ring for as long as you keep events signed with it. To retire it after
that: run `npm run register-audit-keys -- --retire <id>` (the active id can't be retired), then
remove it from the ring on every instance. A retired id stays in the registry, marked retired
(migration 030): gateways no longer need it, events under it can no longer be checked, and
`recover-runs --apply` refuses to remove a run whose `proposed` event names it unless
`--allow-retired-keys`. A retired id stays retired, and can't be made active. An instance whose
ring lacks a registered id in use refuses to start. An instance still running from before the id
was registered refuses a request under an idempotency key whose earlier run it can't check
(`409 AUDIT_PROOF_FAILED`, logged as `audit_key_missing`) rather than create a second run.

`REDACTION_HMAC_KEY` can change without affecting idempotency (since 029).

### Upgrading to migration 028

Migration 028 takes the receipt id away from the login, renumbers receipt ids, records the
legacy cutoff, and adds the slot, idempotency and claim tags (see
[Keys the login could pre-occupy](#keys-the-login-could-pre-occupy)). It needs no preparation
and keeps every row; ids in `approval_receipts` change (1..N, in their old order).

**Stop every gateway instance first.** A gateway built before 028 can't run on it: its
idempotency and catalog inserts name constraints 028 replaces, and the receipts it stored would
carry no tag after the cutoff, so they would never be read. A gateway with this change refuses
to start until 028 is applied (`apply migration 027 and migration 028`).

Since migration 029, changing `REDACTION_HMAC_KEY` no longer affects idempotency.

### Upgrading to migration 027

Migration 027 lets several receipt rows name one decision (see
[Missing approval receipts](#missing-approval-receipts)). It needs no preparation and keeps
every stored receipt. A gateway with this change refuses to start until 027 is applied
(`apply migration 027`). Gateways built before it keep working on the new schema while you
roll out, but they don't check receipt signatures.

### Upgrading to migration 026

Migration 026 aborts if `audit_chain_head` doesn't name the last stored event. That can only
happen if something stored a row past the head, or moved the head. Point the head at the last
event (no rows are deleted, and junk rows stay visible to `verify`), then apply it again:

```sql
UPDATE audit_chain_head h SET seq_no = e.seq_no, event_hash = e.event_hash
  FROM (SELECT seq_no, event_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1) e
 WHERE h.id = 1;
```

Stop every gateway instance first. A gateway built before 026 locks and moves the head itself,
which the app role can no longer do, so all its audit writes would fail.

## Audit chain write limit

Every audit event goes through one chain head: a writer locks it, appends at head + 1 and holds
the lock until its transaction commits. Appends are therefore serial, and adding instances or
connections doesn't raise the limit. Measured on PostgreSQL 16 in Docker on the development
machine (4 CPUs, SSD, `fsync` and `synchronous_commit` on), with one event per transaction:

| Writers | Appends/s | p50 | p99 |
|---|---|---|---|
| 1 | 307 | 3.1 ms | 7.4 ms |
| 4 | 244 | 11.4 ms | 37.9 ms |
| 16 | 206 | 62.5 ms | 169 ms |
| 64 | 205 | 205 ms | 1.29 s |

So plan for **about 200 audited writes per second in total** across all instances (each commit
waits for its WAL flush inside the lock; on a data directory in memory the same test gave
470–580/s). A proposal, a decision and an execution each append one to three events in one
transaction, and every approval detail view appends one. Past the limit, writes queue on the
lock and fail with `lock_timeout` (3 s for `agentgate_app`). The figure depends on the disk's
flush latency: measure on your own storage before relying on it.

Reads don't load a run's `detail_viewed` events (or any type its proof doesn't use), so views
don't slow later reads: with 5000 views on a run, detail and status answered in 7.7 ms and
4.6 ms (median) against 107 ms each before. Junk events of a type the proof does read are still
loaded and checked: 100,000 junk `quorum_vote` rows on one run make each read of that run take
about 5.3 s (0.7 s to load them, 1.2 s to check their HMACs, the rest to log each one as
`audit_event_unverified`). The read still answers correctly.

## Logging

### Gateway

The gateway writes one JSON object per line to stdout. Nothing is written to stderr in normal
operation. Every line has `level` (10 trace, 20 debug, 30 info, 40 warn, 50 error,
60 fatal), `time` (ISO 8601), `pid`, `hostname` and `msg`.

`LOG_LEVEL` sets the lowest level written: `fatal`, `error`, `warn`, `info` (default),
`debug`, `trace` or `silent`. Any other value stops the gateway at start.

**Request lines.** Each request writes one line when its response finishes or its connection
closes. `/health` and `/ready` are not logged. The line is an allowlist:

| Field | Content |
|---|---|
| `msg` | `request completed`, or `request failed` when the request ended in an error |
| `req_id` | ID generated by the gateway; the same value is returned in the `X-Request-Id` response header |
| `req` | `method`, `path` (never the query string), `content_length`, `content_type` |
| `res` | `status`, `content_length`, `content_type` |
| `duration_ms` | Time to the response |
| `actor_id`, `role` | The authenticated caller, when there is one |
| `aborted` | `true` when the client closed the connection before the response was sent. The line is then at `info`, and its `status` was never received. |
| `client_request_id` | The caller's own `X-Request-Id`, only if it is 1–128 letters, digits or `.` `_` `:` `-` |
| `err` | For 5xx responses and errors after the response started (see below) |

Requests with a 4xx status are logged at `warn`, 5xx and errors at `error`, everything else at
`info`. A caller's `X-Request-Id` is never used as the request ID. To trace a failed call, take
`X-Request-Id` from the response and search the logs for that `req_id`. Failed authentication
also writes an `auth_failure` or `auth_rate_limited` line with the client IP address.

**Errors.** Logged errors (`err`) contain the error's `name` and `code`, and these other
fields when present:
- for database errors, `pg`: `severity`, `constraint`, `table`, `column`, `schema`, `routine`;
- `syscall` and `errno`;
- up to 10 stack frames;
- `cause`, with the same fields.

An error's **message is not logged**, because messages can quote request bodies, decrypted
payloads, SQL parameters or upstream responses. Examples are `JSON.parse` errors, Postgres
`detail`, and body-parser errors. The exception is the gateway's own fixed-text errors (for
example `audit key not found`), which are logged with their message and plain details such as
a key ID. A file path in those details (for example an unreadable `AGENT_TOKEN_FILE` or
catalog) is logged in full, spaces included, cut to 512 characters, with control and invisible
formatting characters replaced by `?`. Configuration errors at start are logged the same way and never quote the rejected
value.

Uncaught exceptions and unhandled promise rejections write one `fatal` line, and the gateway
exits with status 1. Node.js warnings are logged at `warn` with their name and code.

**What is never logged:**
- request or response headers, including `Authorization`, `Cookie` and the Slack signature
  headers;
- request or response bodies, and query strings;
- payloads (encrypted or decrypted) and tool output;
- tokens, keys, peppers, and the database password;
- GitHub and Slack responses (only a Slack error code made of plain characters).

Two backstops catch anything that slips past:
1. Credential-named keys (`authorization`, `cookie`, `set-cookie`, `x-slack-signature`,
   `password`, `token`, `secret`, `apiKey`, `privateKey`) are replaced by `[Redacted]` at the
   top level and one level down.
2. Every finished line is checked again, and the following are replaced by `[Redacted]`:
   - the values of the secret settings (`AGENT_TOKEN`, `APPROVER_TOKEN`, `TOKEN_HMAC_PEPPER`,
     `REDACTION_HMAC_KEY`, `GITHUB_TOKEN`, the Slack secrets, each key in `AUDIT_HMAC_KEYS`,
     `PAYLOAD_KEYS` and `RECEIPT_SIGNING_KEYS`, and the password in each `DATABASE_URL*`),
     including values read from `*_FILE`;
   - any `Bearer <token>`;
   - the password in any `scheme://user:password@` connection string.

   Values shorter than 16 characters are matched only inside connection strings, so a short
   development password such as `postgres` doesn't blank that word in every line.

Identifiers are logged: actor, run and correlation IDs, tool names made of plain characters,
client IP addresses on authentication failures, and the catalog path.

### UI

The UI's own server code writes no logs; the output is Next.js's. At start (`instrumentation.ts`)
the UI installs a guard on everything the server process prints:
- An error is printed with its name, code, Next.js digest and stack frames, never its message.
  This includes failed requests, uncaught exceptions and unhandled rejections, which Next.js
  logs and then keeps serving.
- `APPROVER_TOKEN`, `SESSION_PASSWORD`, the session cookie (`pactra_session=…`), any sealed
  session value (`Fe26.2*…`), any `Bearer <token>` and connection-string passwords are replaced
  by `[Redacted]`. This applies to plain text, printed objects and thrown values that aren't
  errors.

### Tests that check this

- Gateway: `npm run test:integration` includes `logRedaction.integration.test.ts`. It starts the
  built server with test secrets and payload text, sends requests that return 200, 400, 401,
  403, 404, 413, 429, 500 and 503, and runs the Slack, executor and sweeper paths. It fails if
  any test value appears in stdout or stderr, if stderr isn't empty, or if a line isn't JSON.
  Lint fails on `console.*` or a second pino logger in gateway server code.
- UI: `npm run test:logs` (after `npm run build`) starts the built UI against a hostile mock
  gateway and raises uncaught errors in it. It fails if any test value appears in the output.

### Clean-up after upgrading from an earlier version

Earlier versions logged the full headers of every gateway request. That included
`Authorization: Bearer <token>` for every agent call and for every call the UI made with its
approver token. Some error messages were also logged in full. These could quote database
values or payload text that failed to parse. If you ran an earlier version:

1. **Delete the old gateway logs and every copy of them**: files you redirected output to, the
   systemd journal, Docker container logs (remove and recreate the container), anything a log
   shipper or aggregator received, and saved terminal output.
2. **Rotate the agent and approver tokens.**
   - Env mode: generate new values (`openssl rand -base64 32`), set `AGENT_TOKEN` and
     `APPROVER_TOKEN` in `packages/gateway/.env`, set the same approver token as
     `APPROVER_TOKEN` in `packages/ui/.env`, give agents their new token, and restart the
     gateway and the UI.
   - DB mode: for each identity run `manage-identity rotate <id> --token-file <new-file>`, then
     `manage-identity commit <id>` once its holder has the new token. Update `APPROVER_TOKEN` in
     `packages/ui/.env` if the UI held one of them, and restart the UI.
3. **Don't regenerate the other keys.** Keys and peppers were never logged, and replacing
   `AUDIT_HMAC_KEYS`, `PAYLOAD_KEYS`, `REDACTION_HMAC_KEY`, `TOKEN_HMAC_PEPPER` or
   `RECEIPT_SIGNING_KEYS` on an install with data breaks verification or decryption of what is
   already stored. Slack signature headers were logged, but each one covers only its own request
   and is refused after five minutes, so the Slack signing secret doesn't need replacing.
