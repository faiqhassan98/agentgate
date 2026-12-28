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
