# agentgate

Runtime execution control for tool-using AI agents: deterministic policy gates,
human approval bound to the exact payload, idempotent execution, and a
tamper-evident audit trail.

> Status: **Weekend 2 of 4**. HTTP API, policy engine, auth, encrypted payload storage, and audit chain are done.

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

# 6. Build and start the gateway (uses DATABASE_URL — agentgate_app connection)
npm run build
npm start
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

agentgate speaks plain HTTP. Tokens, payloads and approval decisions must
travel over HTTPS. Run behind a TLS-terminating reverse proxy (nginx, Caddy,
a load balancer) in any environment beyond localhost.

### Stateless replicas, per-process throttles

agentgate is stateless: multiple replicas can run in parallel, all sharing one
Postgres instance. DB-level caps (rate cap, escalation cap, grind cap) are
enforced globally by that shared database. The in-process token bucket and
in-flight counter (`createActorThrottle`) are **per-process** — an actor spread
across two replicas gets two independent buckets. For strict per-actor burst
control across replicas, run a single gateway process or move the token bucket
into Postgres.

## Trade-offs

| Trade-off | Decision in v0.1 | Rationale |
|---|---|---|
| `POST /actions` throughput | Audit chain serialised globally during the flush critical section | `SELECT FOR UPDATE` on `audit_chain_head` guarantees a gap-free, tamper-evident `seq_no` across all actors. With sharding as a future `hash_version 2`, each shard would get its own lock row, trading global ordering for horizontal scale. |
| Database names | Dev: `agentgate`, integration tests: `agentgate_test` | Integration tests `DROP` and recreate the `public` schema; they must never point at the dev database. Set `DATABASE_URL` / `DATABASE_ADMIN_URL` accordingly. |
