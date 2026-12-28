# Pactra — instructions for Claude Code

MCP action & approval gateway for tool-using AI agents. TypeScript + PostgreSQL, Next.js UI later.
Owner is building it over 4 weekends as a portfolio project. **Weekend 1 is done. Next: Weekend 2.**

Read `docs/design.md` before any design or implementation work. It is the locked spec.

## Rules
- **Scope is frozen.** Do not add features beyond `docs/design.md`. If something seems missing, ask first.
- Security invariants are non-negotiable (see design.md §2). Never weaken them to make a test pass.
- `src/state-machine/machine.ts` stays pure (no I/O). All DB state changes go through
  `applyEvent` (compare-and-set + audit append + queue cleanup in one transaction).
- Every audit append happens inside the same transaction as the state change it records.
- Never read `actor_id` or `approved_by` from a request body — only from the authenticated identity.
- Use `ReasonCode` from `src/errors/codes.ts` for every block/escalate/failure reason.
- Add tests with every change. Property tests (fast-check) for anything touching transitions.
- Do not run `npm audit fix --force`. Keep TypeScript on v5 (ts-jest does not support v7).
- No regex with unbounded quantifiers (`+`, `*`, or `{n,}` with no upper bound) on user-controlled input. Gate per-character scans with a cheap string check (e.g. `str.includes('@')`) before running the regex.

## Commands
```bash
docker compose up -d postgres postgres-test   # from repo root (dev :5432, tests :5433)
cd packages/gateway
npm test                              # unit + property tests (no DB)
npm run test:integration              # needs postgres-test + TEST_DATABASE_URL (.env.test)
npm run typecheck
```
Integration tests DROP and recreate the `public` schema and ALTER cluster roles. They read only
`TEST_DATABASE_URL` (never `DATABASE_URL`) and refuse any database that isn't named `*_test` and
marked `pactra:disposable-test-database` (`test/helpers/testDb.ts`). Never weaken that guard or
add the marker to a database you want to keep.