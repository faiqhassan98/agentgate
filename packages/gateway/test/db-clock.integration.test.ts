/**
 * DB-clock integration tests (amendment items 2, 5, 7 from the approved plan).
 *
 * 1. Monotonic clamp
 * 2. Injected clock wins when provided
 * 3. propose() TTL is DB-derived (item 1 replacement for the vacuous SQL INSERT test)
 * 4. Hash chain validates with DB-derived stamps
 * 5–7. withDbNow guard unit tests
 * 8. E2E: approve TTL check uses DB time, not JS Date (item 2)
 * 9. DB-time window boundary tests — one event inside and one outside each window (item 3)
 */

import { randomUUID } from 'node:crypto';
import { createHash } from 'node:crypto';
import { Pool } from 'pg';
import { batchFlush, loadChain } from '../src/audit/writer';
import { verifyChain } from '../src/audit/chain';
import { resetAndMigrate } from './helpers/migrate';
import { makeKeyRing, type GatewayConfig } from '../src/config';
import type { Clock } from '../src/clock';
import { withDbNow_TEST_ONLY } from '../src/state-machine/repository';
import { ToolCatalog } from '../src/tools/registry';
import { createActionService } from '../src/services/ActionService';
import { createApprovalService } from '../src/services/ApprovalService';
import { createPolicyEngine } from '../src/policy/engine';
import { escalationCapRule } from '../src/policy/rules/escalationCap';
import { rateCapRule } from '../src/policy/rules/rateCap';
import { circuitBreakerRule } from '../src/policy/rules/circuitBreaker';
import {
  ESCALATION_CAP, ESCALATION_WINDOW_MS,
  GRIND_CAP, GRIND_WINDOW_MS,
  PRE_CHECK_CAP, PRE_CHECK_WINDOW_MS,
  MISMATCH_CAP, MISMATCH_WINDOW_MS,
  READ_RATE_CAP,
} from '../src/policy/limits';
import { bindingHash } from '../src/audit/canonical';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';

const KEY = makeKeyRing('db-clock-test-key');
const url = testDatabaseUrl();
const admin = new Pool({ connectionString: url });
const gw = new Pool({ connectionString: url, options: '-c role=gateway_role' });

// doNotFake list: allow async plumbing to run while only JS Date is shifted.
const DO_NOT_FAKE = [
  'setTimeout', 'setInterval', 'setImmediate',
  'clearTimeout', 'clearInterval', 'clearImmediate',
  'nextTick', 'queueMicrotask', 'performance',
] as const;

// ---- Service-level test infrastructure (items 1, 2, 3 boundary: pre-check, mismatch) ----

const svcPool = new Pool({ connectionString: url });

function tokenHash(t: string): Buffer {
  return createHash('sha256').update(t).digest();
}

const svcCatalog = new ToolCatalog();
svcCatalog.register('dbc_write', {
  actionClass: 'write',
  riskTier: 2,
  schema: {
    type: 'object',
    additionalProperties: false,
    maxProperties: 1,
    properties: { x: { type: 'number' } },
  },
});

const SVC_ACTOR = 'dbc-svc-actor';
const SVC_APPROVER = 'dbc-svc-approver';

const svcConfig: GatewayConfig = {
  agentId: SVC_ACTOR,
  agentTokenHash: tokenHash('agent-tok'),
  approverId: SVC_APPROVER,
  approverTokenHash: tokenHash('approver-tok'),
  auditHmacKeys: KEY,
  payloadKeys: makeKeyRing(Buffer.from('b'.repeat(64), 'hex')),
  databaseUrl: url,
  defaultTtlSeconds: 300,
  advisoryThreshold: 0.8,
  catalogVersion: undefined,
  dbPoolMax: 20,
  maxInFlightPerActor: 10,
  rateBucketCapacity: 20,
  rateBucketRefillPerSec: 10,
  sweeperIntervalMs: 5000,
  sweeperBatchSize: 100,
  executingStaleSeconds: 300,
  retentionDays: 30,
  runIndexWarnEntries: 100_000,
  runIndexRefreshMs: 5000,
  trustProxyHops: 0,
  authFailBurst: 10,
  authFailPerMin: 30,
  hsts: false,
  redactionHmacKey: 'dbc-redaction-key-that-is-32ch!!',
  identityMode: 'env',
  executorPollMs: 2000,
  executorBatchSize: 5,
  circuitBreakerResetSecs: 300,
  resultRetentionHours: 24,
  executionWindowSecs: 900,
  executorEnabled: false,
  tier3ApprovalQuorum: 1,
};

const svcPolicy = createPolicyEngine(svcConfig, svcCatalog);
const svcActionSvc = createActionService(svcPool, svcConfig, svcPolicy, svcCatalog);
const svcApprovalSvc = createApprovalService(svcPool, svcConfig);

beforeAll(async () => { await resetAndMigrate(admin); });
afterAll(async () => {
  await gw.end();
  await admin.end();
  await svcPool.end();
});

// ---------------------------------------------------------------------------
// 1. Monotonic clamp
// ---------------------------------------------------------------------------

test('monotonic clamp: batch stamped after a slightly future-dated verified head does not go backwards', async () => {
  // Seed a verified audit event 0.8 s ahead of DB time (a small clock step back; the
  // writer follows a verified head up to MAX_FOLLOW_AHEAD_MS = 1 s, the database refuses
  // more than 2 s). Then flush without a clock (production path) and verify the new
  // event is clamped to >= the seed's timestamp. A head further ahead, or an unverified
  // one, is not followed at all: see poisonRows.integration.test.ts.
  const { rows: nowRows } = await admin.query<{ now: Date }>('SELECT clock_timestamp() AS now');
  const futureDate = new Date(nowRows[0]!.now.getTime() + 800);
  const futureClock: Clock = { now: () => futureDate };

  const c1 = await gw.connect();
  let seedEvents;
  try {
    await c1.query('BEGIN');
    seedEvents = await batchFlush(c1, [{
      actionRunId: '00000000-0000-0000-0000-000000000000', correlationId: 'test-correlation',
      eventType: 'proposed',
      actorId: 'clamp-seed',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
    }], KEY, futureClock);
    await c1.query('COMMIT');
  } finally { c1.release(); }

  expect(new Date(seedEvents[0]!.createdAt).getTime()).toBeCloseTo(futureDate.getTime(), -3);

  // Now flush without an injected clock — production path uses DB time + clamp.
  const c2 = await gw.connect();
  let events;
  try {
    await c2.query('BEGIN');
    events = await batchFlush(c2, [{
      actionRunId: '00000000-0000-0000-0000-000000000001', correlationId: 'test-correlation',
      eventType: 'proposed',
      actorId: 'clamp-next',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
    }], KEY);
    await c2.query('COMMIT');
  } finally { c2.release(); }

  expect(events).toHaveLength(1);
  const ev = events[0]!;

  // The clamped timestamp must be >= the future seed event's created_at (NTP step-back protection).
  expect(new Date(ev.createdAt).getTime())
    .toBeGreaterThanOrEqual(new Date(seedEvents[0]!.createdAt).getTime());

  // Chain must still be valid end-to-end.
  const c3 = await gw.connect();
  try {
    expect(verifyChain(await loadChain(c3), KEY)).toMatchObject({ valid: true });
  } finally { c3.release(); }
}, 15000);

// ---------------------------------------------------------------------------
// 2. Injected clock wins when provided
// ---------------------------------------------------------------------------

test('injected Clock.now() wins over DB time when explicitly provided', async () => {
  // In the past: the database refuses a created_at more than 2 s ahead of its clock
  // (migration 026), injected or not.
  const fixedTs = new Date('2020-01-01T00:00:00.000Z');
  const injectedClock: Clock = { now: () => fixedTs };

  const c = await gw.connect();
  let events;
  try {
    await c.query('BEGIN');
    events = await batchFlush(c, [{
      actionRunId: '00000000-0000-0000-0000-000000000002', correlationId: 'test-correlation',
      eventType: 'proposed',
      actorId: 'injected-clock-actor',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
    }], KEY, injectedClock);
    await c.query('COMMIT');
  } finally { c.release(); }

  expect(events[0]!.createdAt).toBe(fixedTs.toISOString());
});

// ---------------------------------------------------------------------------
// 3. propose() TTL is DB-derived, not JS Date (item 1 — replaces vacuous SQL INSERT test)
// ---------------------------------------------------------------------------

test.each([
  ['JS Date +10 min', +10 * 60_000],
  ['JS Date -10 min', -10 * 60_000],
])(
  'propose() ttl_expires_at uses DB clock, not faked JS Date (%s)',
  async (_label, offsetMs) => {
    jest.useFakeTimers({ now: Date.now() + offsetMs, doNotFake: [...DO_NOT_FAKE] });
    try {
      const idem = randomUUID();
      const result = await svcActionSvc.propose({
        actorId: SVC_ACTOR,
        idempotencyKey: idem,
        toolName: 'dbc_write',
        payload: { x: 1 },
      });

      expect(result.kind).toBe('pending_approval');
      if (result.kind !== 'pending_approval') return;

      // Read stored TTL and DB time in one query to minimise clock drift.
      const { rows: ttlRows } = await admin.query<{
        ar_ttl: Date;
        db_now: Date;
      }>(
        `SELECT ttl_expires_at AS ar_ttl, clock_timestamp() AS db_now
         FROM action_runs WHERE correlation_id = $1`,
        [result.correlationId],
      );

      expect(ttlRows[0]).toBeDefined();
      const row = ttlRows[0]!;

      // Stored TTL must be ~defaultTtlSeconds after DB time, NOT after the faked JS Date.
      // db_now is sampled after the INSERT, so it's slightly later than the actual insert
      // time; allow 2 s tolerance.
      const arTtlMs  = row.ar_ttl.getTime();
      const dbNowMs  = row.db_now.getTime();
      expect(Math.abs(arTtlMs - (dbNowMs + svcConfig.defaultTtlSeconds * 1_000)))
        .toBeLessThan(2_000);

      // Returned ttlExpiresAt must match stored (pg driver truncates us → ms; allow 1 ms).
      expect(Math.abs(result.ttlExpiresAt.getTime() - arTtlMs)).toBeLessThanOrEqual(1);
    } finally {
      jest.useRealTimers();
    }
  },
  10_000,
);

// ---------------------------------------------------------------------------
// 4. Hash chain validates with DB-derived stamps (Postgres microseconds → JS ms)
// ---------------------------------------------------------------------------

test('flush with DB time (no injected clock), loadChain, verifyChain valid', async () => {
  // Record head before so we can isolate our events.
  const { rows: headRows } = await gw.query<{ seq_no: string }>(
    'SELECT seq_no FROM audit_chain_head WHERE id = 1',
  );
  const startSeq = headRows[0]!.seq_no;

  const c = await gw.connect();
  let flushed;
  try {
    await c.query('BEGIN');
    flushed = await batchFlush(c, [
      { actionRunId: '00000000-0000-0000-0000-000000000003', correlationId: 'test-correlation', eventType: 'proposed', actorId: 'chain-db-ts', toolName: 't', payloadHash: 'a'.repeat(64) },
      { actionRunId: '00000000-0000-0000-0000-000000000004', correlationId: 'test-correlation', eventType: 'escalated', actorId: 'chain-db-ts', toolName: 't', payloadHash: 'a'.repeat(64) },
    ], KEY /* no clock — production path */);
    await c.query('COMMIT');
  } finally { c.release(); }

  // Timestamps must be identical within the batch (same DB clock_timestamp() read).
  expect(flushed[0]!.createdAt).toBe(flushed[1]!.createdAt);

  // Load from DB and verify HMAC chain — this round-trips through Postgres storage.
  const c2 = await gw.connect();
  try {
    const chain = await loadChain(c2);
    const result = verifyChain(chain, KEY);
    expect(result.valid).toBe(true);

    // The flushed events are present and their createdAt survived the round-trip.
    const mine = chain.filter(e => e.seqNo > Number(startSeq));
    expect(mine.length).toBeGreaterThanOrEqual(2);
    const last = mine[mine.length - 1]!;
    // Both flushed events share the same DB-derived timestamp.
    expect(last.createdAt).toBe(flushed[flushed.length - 1]!.createdAt);
  } finally { c2.release(); }
});

// ---------------------------------------------------------------------------
// 5–7. withDbNow guard: repository throws on invalid DB clock value
// ---------------------------------------------------------------------------

test('withDbNow guard throws when dbNow is not a valid Date', () => {
  expect(() => withDbNow_TEST_ONLY({ type: 'approve', approverId: 'h', payloadHash: 'x' }, new Date('invalid')))
    .toThrow(/DB clock unavailable/);

  expect(() => withDbNow_TEST_ONLY({ type: 'expire' }, new Date('not-a-date')))
    .toThrow(/DB clock unavailable/);
});

test('withDbNow passes through non-time events unchanged', () => {
  const ev = { type: 'policy_allow' as const };
  const result = withDbNow_TEST_ONLY(ev, new Date());
  expect(result).toEqual(ev);
});

test('withDbNow injects now into approve and expire events', () => {
  const dbNow = new Date('2025-06-01T12:00:00Z');
  const approve = withDbNow_TEST_ONLY({ type: 'approve', approverId: 'h', payloadHash: 'ph' }, dbNow);
  expect(approve).toMatchObject({ type: 'approve', now: dbNow });

  const expire = withDbNow_TEST_ONLY({ type: 'expire' }, dbNow);
  expect(expire).toMatchObject({ type: 'expire', now: dbNow });
});

// ---------------------------------------------------------------------------
// 8. E2E: approve TTL check uses DB time, not JS Date (item 2)
// ---------------------------------------------------------------------------

test('approve rejects expired TTL even when JS Date is 10 min in the past', async () => {
  // 8a. propose + approve succeeds (baseline — confirms the happy path works).
  const r1 = await svcActionSvc.propose({
    actorId: SVC_ACTOR,
    idempotencyKey: randomUUID(),
    toolName: 'dbc_write',
    payload: { x: 2 },
  });
  expect(r1.kind).toBe('pending_approval');
  if (r1.kind !== 'pending_approval') return;

  const a1 = await svcApprovalSvc.approve({
    approverId: SVC_APPROVER,
    correlationId: r1.correlationId,
    bindingHash: bindingHash('dbc_write', null, { x: 2 }),
  });
  expect(a1.kind).toBe('approved');

  // 8b. Propose second run with a 1 s TTL and let it pass (the TTL recorded in its
  //     proposed event: a TTL changed with SQL no longer matches the audit log and is
  //     refused as AUDIT_PROOF_FAILED), then try to approve with JS Date faked -10 min
  //     (a JS-clock decision would wrongly allow it).
  const shortTtl = createActionService(svcPool, { ...svcConfig, defaultTtlSeconds: 1 }, svcPolicy, svcCatalog);
  const r2 = await shortTtl.propose({
    actorId: SVC_ACTOR,
    idempotencyKey: randomUUID(),
    toolName: 'dbc_write',
    payload: { x: 3 },
  });
  expect(r2.kind).toBe('pending_approval');
  if (r2.kind !== 'pending_approval') return;
  await new Promise(r => setTimeout(r, 1_500));

  jest.useFakeTimers({ now: Date.now() - 10 * 60_000, doNotFake: [...DO_NOT_FAKE] });
  try {
    const a2 = await svcApprovalSvc.approve({
      approverId: SVC_APPROVER,
      correlationId: r2.correlationId,
      bindingHash: bindingHash('dbc_write', null, { x: 3 }),
    });
    // DB clock sees TTL already expired; JS Date (−10 min) would have allowed it.
    expect(a2.kind).toBe('approval_expired');
  } finally {
    jest.useRealTimers();
  }
}, 10_000);

// ---------------------------------------------------------------------------
// 9. DB-time window boundary tests (item 3)
//
// Each window has an "inside" case (1 s inside the window → rule triggers) and an
// "outside" case (1 s outside → rule does NOT trigger).  Every test calls the
// production rule/service with the actual imported constants, so a constant
// mutation makes the test fail.
// ---------------------------------------------------------------------------

// ---- helpers ----

/** Seed N audit_events at a fixed past time using batchFlush. No FK on action_run_id. */
async function seedAuditEvents(
  actorId: string,
  eventType: string,
  count: number,
  pastMs: number,  // ms before DB clock_timestamp() at seed time
): Promise<void> {
  const { rows: nowRows } = await admin.query<{ db_now: Date }>('SELECT clock_timestamp() AS db_now');
  const seedTime = new Date(nowRows[0]!.db_now.getTime() - pastMs);
  const seedClock: Clock = { now: () => seedTime };

  const inputs = Array.from({ length: count }, (_, i) => ({
    actionRunId: `00000000-0000-0000-0001-${String(i).padStart(12, '0')}`, correlationId: 'test-correlation',
    eventType,
    actorId,
    toolName: 'dbc_write',
    payloadHash: 'a'.repeat(64),
  }));

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await batchFlush(c, inputs, KEY, seedClock);
    await c.query('COMMIT');
  } finally { c.release(); }
}

/**
 * Seed N action_runs at a fixed past time using an explicit created_at. Since
 * migration 029 the database sets created_at on insert, so the owner seeds this
 * history with the triggers bypassed for the one transaction (adminSeed).
 */
async function seedActionRuns(actorId: string, count: number, pastSecs: number): Promise<void> {
  await adminSeed(admin,
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, ttl_expires_at, created_at)
     SELECT gen_random_uuid()::text, gen_random_uuid()::text,
            'dbc_write', 'write', $1, $2, 'proposed', 1,
            clock_timestamp() + interval '300 seconds',
            clock_timestamp() - make_interval(secs => $3)
     FROM generate_series(1, $4)`,
    [actorId, 'a'.repeat(64), pastSecs, count],
  );
}

// ---- 9a. Escalation cap boundary (5 min = ESCALATION_WINDOW_MS) ----

test('escalation cap: event inside window is counted (inside boundary)', async () => {
  const actor = 'bnd-esc-in';
  await seedAuditEvents(actor, 'escalated', ESCALATION_CAP, ESCALATION_WINDOW_MS - 1_000);

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [actor]);
    const verdicts = await escalationCapRule(c, actor, 'write', null);
    await c.query('COMMIT');
    expect(verdicts.find(v => v.rule === 'escalationCap')?.outcome).toBe('block');
  } finally { c.release(); }
}, 10_000);

test('escalation cap: event outside window is not counted (outside boundary)', async () => {
  const actor = 'bnd-esc-out';
  await seedAuditEvents(actor, 'escalated', ESCALATION_CAP, ESCALATION_WINDOW_MS + 1_000);

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [actor]);
    const verdicts = await escalationCapRule(c, actor, 'write', null);
    await c.query('COMMIT');
    expect(verdicts.find(v => v.rule === 'escalationCap')?.outcome).toBe('allow');
  } finally { c.release(); }
}, 10_000);

// ---- 9b. Grind cap boundary (10 min = GRIND_WINDOW_MS) ----
// GRIND_CAP runs checked as: count > GRIND_CAP (strict), so seed GRIND_CAP + 1 rows.

test('grind cap: runs inside window are counted (inside boundary)', async () => {
  const actor = 'bnd-grind-in';
  await seedActionRuns(actor, GRIND_CAP + 1, GRIND_WINDOW_MS / 1_000 - 1);

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [actor]);
    const verdicts = await escalationCapRule(c, actor, 'write', null);
    await c.query('COMMIT');
    expect(verdicts.find(v => v.rule === 'grindCap')?.outcome).toBe('block');
  } finally { c.release(); }
}, 10_000);

test('grind cap: runs outside window are not counted (outside boundary)', async () => {
  const actor = 'bnd-grind-out';
  await seedActionRuns(actor, GRIND_CAP + 1, GRIND_WINDOW_MS / 1_000 + 1);

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT pg_advisory_xact_lock(hashtext($1))', [actor]);
    const verdicts = await escalationCapRule(c, actor, 'write', null);
    await c.query('COMMIT');
    expect(verdicts.find(v => v.rule === 'grindCap')?.outcome).toBe('allow');
  } finally { c.release(); }
}, 10_000);

// ---- 9c. Pre-check window boundary (PRE_CHECK_WINDOW_MS, PRE_CHECK_CAP) ----
// Pre-check uses >=, cap check is > PRE_CHECK_CAP (strict), so seed PRE_CHECK_CAP + 1.

test('pre-check: runs inside window trigger rate_limited (inside boundary)', async () => {
  const actor = 'bnd-pre-in';
  await seedActionRuns(actor, PRE_CHECK_CAP + 1, PRE_CHECK_WINDOW_MS / 1_000 - 1);

  const result = await svcActionSvc.propose({
    actorId: actor,
    idempotencyKey: randomUUID(),
    toolName: 'dbc_write',
    payload: { x: 10 },
  });
  expect(result.kind).toBe('rate_limited');
}, 10_000);

test('pre-check: runs outside window do not trigger rate_limited (outside boundary)', async () => {
  const actor = 'bnd-pre-out';
  await seedActionRuns(actor, PRE_CHECK_CAP + 1, PRE_CHECK_WINDOW_MS / 1_000 + 1);

  const result = await svcActionSvc.propose({
    actorId: actor,
    idempotencyKey: randomUUID(),
    toolName: 'dbc_write',
    payload: { x: 10 },
  });
  expect(result.kind).not.toBe('rate_limited');
}, 10_000);

// ---- 9d. Mismatch cap boundary (MISMATCH_WINDOW_MS, MISMATCH_CAP) ----
// Mismatch uses >=, cap check is >= MISMATCH_CAP (non-strict), so seed exactly MISMATCH_CAP.

test('mismatch cap: events inside window trigger idempotent_mismatch_capped (inside boundary)', async () => {
  const actor = 'bnd-mis-in';
  // Seed an initial run so we can trigger a mismatch against it.
  const initIdem = randomUUID();
  await svcActionSvc.propose({
    actorId: actor, idempotencyKey: initIdem, toolName: 'dbc_write', payload: { x: 7 },
  });

  await seedAuditEvents(actor, 'idempotency_mismatch', MISMATCH_CAP, MISMATCH_WINDOW_MS - 1_000);

  const result = await svcActionSvc.propose({
    actorId: actor, idempotencyKey: initIdem, toolName: 'dbc_write', payload: { x: 99 },
  });
  expect(result.kind).toBe('idempotent_mismatch_capped');
}, 15_000);

test('mismatch cap: events outside window do not trigger cap (outside boundary)', async () => {
  const actor = 'bnd-mis-out';
  const initIdem = randomUUID();
  await svcActionSvc.propose({
    actorId: actor, idempotencyKey: initIdem, toolName: 'dbc_write', payload: { x: 7 },
  });

  await seedAuditEvents(actor, 'idempotency_mismatch', MISMATCH_CAP, MISMATCH_WINDOW_MS + 1_000);

  const result = await svcActionSvc.propose({
    actorId: actor, idempotencyKey: initIdem, toolName: 'dbc_write', payload: { x: 99 },
  });
  expect(result.kind).toBe('idempotent_mismatch');
}, 15_000);

// ---- 9e. Rate-cap minute bucket boundary ----
// Seeds the current/previous minute bucket and verifies that only the current
// minute's count is summed against the cap.

test('rate-cap: current-minute count at capacity triggers escalate (inside boundary)', async () => {
  const actor = 'bnd-rc-in';
  const tool  = 'dbc_read';

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    // Seed current-minute bucket at READ_RATE_CAP (capacity).
    await c.query(
      `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
       VALUES ($1, $2, DATE_TRUNC('minute', clock_timestamp()), $3)
       ON CONFLICT (actor_id, tool_name, window_start) DO UPDATE SET action_count = $3`,
      [actor, tool, READ_RATE_CAP],
    );
    // One more call → increments to READ_RATE_CAP + 1 → escalate.
    const verdict = await rateCapRule(c, actor, tool, 'read', null);
    await c.query('COMMIT');
    expect(verdict.outcome).toBe('escalate');
  } finally { c.release(); }
}, 10_000);

test('rate-cap: previous-minute count does not affect current bucket (outside boundary)', async () => {
  const actor = 'bnd-rc-out';
  const tool  = 'dbc_read';

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    // Seed PREVIOUS minute bucket at capacity — should not roll into the new bucket.
    await c.query(
      `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
       VALUES ($1, $2, DATE_TRUNC('minute', clock_timestamp()) - interval '1 minute', $3)
       ON CONFLICT (actor_id, tool_name, window_start) DO UPDATE SET action_count = $3`,
      [actor, tool, READ_RATE_CAP],
    );
    // Rule creates a fresh row for the current minute with count=1 → allow.
    const verdict = await rateCapRule(c, actor, tool, 'read', null);
    await c.query('COMMIT');
    expect(verdict.outcome).toBe('allow');
  } finally { c.release(); }
}, 10_000);

// ---- 9f. Circuit-breaker reset_at boundary ----

test('circuit-breaker: tripped with future reset_at blocks (inside boundary)', async () => {
  const tool = 'bnd-cb-in';
  await admin.query(
    `INSERT INTO circuit_breaker (tool_name, tripped, reset_at)
     VALUES ($1, true, clock_timestamp() + interval '1 second')
     ON CONFLICT (tool_name) DO UPDATE SET tripped = true, reset_at = clock_timestamp() + interval '1 second'`,
    [tool],
  );

  const c = await gw.connect();
  try {
    const verdict = await circuitBreakerRule(c, tool, null, 300);
    expect(verdict.outcome).toBe('block');
  } finally { c.release(); }
}, 10_000);

test('circuit-breaker: tripped with past reset_at allows (outside boundary)', async () => {
  const tool = 'bnd-cb-out';
  await admin.query(
    `INSERT INTO circuit_breaker (tool_name, tripped, reset_at)
     VALUES ($1, true, clock_timestamp() - interval '1 second')
     ON CONFLICT (tool_name) DO UPDATE SET tripped = true, reset_at = clock_timestamp() - interval '1 second'`,
    [tool],
  );

  const c = await gw.connect();
  try {
    const verdict = await circuitBreakerRule(c, tool, null, 300);
    expect(verdict.outcome).toBe('allow');
  } finally { c.release(); }
}, 10_000);
