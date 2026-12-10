# agentgate — instructions for Claude Code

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
docker compose up -d postgres         # from repo root
cd packages/gateway
npm test                              # unit + property tests
npm run test:integration              # needs the Postgres container running
npm run typecheck
```
Integration tests DROP and recreate the `public` schema — only ever point them at the test DB.