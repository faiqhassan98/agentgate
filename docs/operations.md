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
- `2` — config error (missing `DATABASE_URL_VERIFIER` or `GATEWAY_DIR`)
- `3` — could not complete (DB unreachable, terminated mid-run, or other execution failure)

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
