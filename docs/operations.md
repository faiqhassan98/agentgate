# agentgate — Operations Guide

## Audit Chain Anchoring

The agentgate audit chain is append-only and HMAC-chained. To detect truncation or
tampering, regularly export the chain head to off-host storage and verify the chain
against that export.

The `scripts/audit-anchor.sh` script wraps the `export-head` and `verify-chain` CLI
tools for use in cron jobs and systemd timers.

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
scripts/audit-anchor.sh export-head /var/lib/agentgate/anchors
```

**Exit codes:**
- `0` — head exported successfully
- `2` — config/usage error (missing env vars, GATEWAY_DIR, or destination directory)
- `3` — could not complete after connecting (query or write failed)

#### `verify <head-file>`

Verifies the full audit chain against the DB and checks the given head file.
Run this after every export and before any chain-sensitive operation.

```bash
scripts/audit-anchor.sh verify /var/lib/agentgate/anchors/audit-head-20260101T000000Z.json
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
0 */6 * * * agentgate /opt/agentgate/scripts/audit-anchor.sh export-head /var/lib/agentgate/anchors && \
  /opt/agentgate/scripts/audit-anchor.sh verify "$(ls -t /var/lib/agentgate/anchors/audit-head-*.json | head -1)"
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
ExecStart=/opt/agentgate/scripts/audit-anchor.sh export-head /var/lib/agentgate/anchors
ExecStartPost=/bin/bash -c '/opt/agentgate/scripts/audit-anchor.sh verify "$(ls -t /var/lib/agentgate/anchors/audit-head-*.json | head -1)"'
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
export DATABASE_URL="postgres://verifier:password@db:5432/agentgate"
export AUDIT_HMAC_KEYS="k1:your-key-here"
export AUDIT_HMAC_ACTIVE_KEY_ID="k1"

latest=$(ls -t /var/lib/agentgate/anchors/audit-head-*.json | head -1)
scripts/audit-anchor.sh verify "${latest}"
```

Exit code 0 means the chain is intact and matches the exported head.
Exit code 1 means a mismatch was detected — investigate immediately.
