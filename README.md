# agentgate

Runtime execution control for tool-using AI agents: deterministic policy gates,
human approval bound to the exact payload, idempotent execution, and a
tamper-evident audit trail.

> Status: **Weekend 1 of 4**. Core state machine, schema and audit chain are done.
> No HTTP API, policy rules or connectors yet.

## Quick start

```bash
docker compose up -d postgres
cd packages/gateway && npm ci
npm test                    # unit + property-based tests (no DB)
npm run test:integration    # against Postgres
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
