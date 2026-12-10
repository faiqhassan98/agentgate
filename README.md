# agentgate

Runtime execution control for tool-using AI agents: deterministic policy gates,
human approval bound to the exact payload, idempotent execution, and a
tamper-evident audit trail.

> Status: **Weekend 1 of 4**. Core state machine, schema and audit chain are done.
> No HTTP API, policy rules or connectors yet.

## Quick start

```bash
# 1. Start Postgres
docker compose up -d postgres

# 2. Install dependencies
cd packages/gateway && npm ci

# 3. Apply migrations (uses DATABASE_ADMIN_URL — superuser connection)
#    Copy .env.example → .env and fill in DATABASE_ADMIN_URL and the app credentials.
npm run migrate

# 4. Set the agentgate_app password
#    The docker-compose init script (scripts/init-dev.sql) sets it automatically on a
#    fresh volume. If the volume already exists, set it manually:
#      docker exec -it <container> psql -U postgres -c "ALTER ROLE agentgate_app PASSWORD 'your-password';"
#    Or tear down the volume and let the init script run again:
#      docker compose down -v && docker compose up -d postgres

# 5. Run tests
npm test                    # unit + property-based tests (no DB)
npm run test:integration    # against Postgres

# 6. Start the gateway (uses DATABASE_URL — agentgate_app connection)
node dist/server.js
```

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

## Known limits (so far)

- A DB superuser can still drop the triggers. The HMAC key makes that rewrite *detectable*;
  exporting the chain head externally (Weekend 2) makes it *provable*.
- Policy rules, auth, encrypted payload storage, redaction and connectors land in Weekends 2–3.

## Trade-offs

| Trade-off | Decision in v0.1 | Rationale |
|---|---|---|
| `POST /actions` throughput | Serialised on the audit chain head per actor | `SELECT FOR UPDATE` on `audit_chain_head` guarantees a gap-free, tamper-evident `seq_no`. Throughput scales per-actor; a future version can shard by actor. |
| Database names | Dev: `agentgate`, integration tests: `agentgate_test` | Integration tests `DROP` and recreate the `public` schema; they must never point at the dev database. Set `DATABASE_URL` / `DATABASE_ADMIN_URL` accordingly. |
