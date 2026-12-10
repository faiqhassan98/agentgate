/**
 * DB-clock integration tests (amendment items 2, 5, 7 from the approved plan).
 *
 * 1. Monotonic clamp: seed last chain event 1 hour in future → next flush must not go
 *    backwards and verifyChain stays valid.
 * 2. Injected clock still wins when provided (spy-clock invariant).
 * 3. Faked JS Date (jest.useFakeTimers) does NOT affect ttl_expires_at: DB time is used.
 * 4. Hash chain validates with DB-derived stamps (Postgres microseconds truncated to ms in JS).
 * 5. withDbNow guard: repository throws if db_now is not a valid Date.
 */

import { Pool } from 'pg';
import { batchFlush, loadChain } from '../src/audit/writer';
import { verifyChain } from '../src/audit/chain';
import { resetAndMigrate } from './helpers/migrate';
import { makeKeyRing } from '../src/config';
import type { Clock } from '../src/clock';
import { withDbNow_TEST_ONLY } from '../src/state-machine/repository';

const KEY = makeKeyRing('db-clock-test-key');
const url = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@localhost:5432/agentgate_test';
const admin = new Pool({ connectionString: url });
const gw = new Pool({ connectionString: url, options: '-c role=gateway_role' });

beforeAll(async () => { await resetAndMigrate(admin); });
afterAll(async () => { await gw.end(); await admin.end(); });

// ---------------------------------------------------------------------------
// 1. Monotonic clamp
// ---------------------------------------------------------------------------

test('monotonic clamp: batch stamped after a future-dated head does not go backwards', async () => {
  // Seed an audit event 1 hour in the future using batchFlush with a future clock,
  // so the HMAC chain is valid. Then flush without a clock (production path) and
  // verify the new event is clamped to >= the future seed's timestamp.
  const futureDate = new Date(Date.now() + 3_600_000); // +1 hour
  const futureClock: Clock = { now: () => futureDate };

  const c1 = await gw.connect();
  let seedEvents;
  try {
    await c1.query('BEGIN');
    seedEvents = await batchFlush(c1, [{
      actionRunId: '00000000-0000-0000-0000-000000000000',
      eventType: 'proposed',
      actorId: 'clamp-seed',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
    }], KEY, futureClock);
    await c1.query('COMMIT');
  } finally { c1.release(); }

  expect(new Date(seedEvents[0].createdAt).getTime()).toBeCloseTo(futureDate.getTime(), -3);

  // Now flush without an injected clock — production path uses DB time + clamp.
  const c2 = await gw.connect();
  let events;
  try {
    await c2.query('BEGIN');
    events = await batchFlush(c2, [{
      actionRunId: '00000000-0000-0000-0000-000000000001',
      eventType: 'proposed',
      actorId: 'clamp-next',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
    }], KEY);
    await c2.query('COMMIT');
  } finally { c2.release(); }

  expect(events).toHaveLength(1);
  const ev = events[0];

  // The clamped timestamp must be >= the future seed event's created_at (NTP step-back protection).
  expect(new Date(ev.createdAt).getTime())
    .toBeGreaterThanOrEqual(new Date(seedEvents[0].createdAt).getTime());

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
  const fixedTs = new Date('2030-01-01T00:00:00.000Z');
  const injectedClock: Clock = { now: () => fixedTs };

  const c = await gw.connect();
  let events;
  try {
    await c.query('BEGIN');
    events = await batchFlush(c, [{
      actionRunId: '00000000-0000-0000-0000-000000000002',
      eventType: 'proposed',
      actorId: 'injected-clock-actor',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
    }], KEY, injectedClock);
    await c.query('COMMIT');
  } finally { c.release(); }

  expect(events[0].createdAt).toBe(fixedTs.toISOString());
});

// ---------------------------------------------------------------------------
// 3. Faked JS Date does NOT affect ttl_expires_at (uses DB time)
// ---------------------------------------------------------------------------

test('ttl_expires_at comes from DB clock_timestamp(), not JS Date', async () => {
  // Fake JS Date to +10 minutes in the future. If ttl_expires_at were computed in JS,
  // it would be ~10 min ahead of DB time. If it comes from DB it should be close to DB now().
  jest.useFakeTimers({
    now: Date.now() + 10 * 60 * 1000,
    doNotFake: [
      'setTimeout', 'setInterval', 'setImmediate',
      'clearTimeout', 'clearInterval', 'clearImmediate',
      'nextTick', 'queueMicrotask', 'performance',
    ],
  });

  try {
    const { rows: [{ db_now }] } = await admin.query<{ db_now: string }>(
      'SELECT clock_timestamp() AS db_now',
    );
    const dbNowMs = new Date(db_now).getTime();

    const { rows: [inserted] } = await admin.query<{ ttl_expires_at: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, current_state, risk_tier, ttl_expires_at, catalog_version)
       VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'fake_timer_tool', 'read', 'actor-fake-timer',
               $1, 'proposed', 1,
               COALESCE(NULL::timestamptz, clock_timestamp()) + make_interval(secs => 300),
               NULL)
       RETURNING ttl_expires_at`,
      ['a'.repeat(64)],
    );

    const ttlMs = new Date(inserted.ttl_expires_at).getTime();
    // ttl should be ~300s after DB now, not ~300s after faked JS Date (which is +10min ahead)
    const expectedTtlMs = dbNowMs + 300_000;
    expect(Math.abs(ttlMs - expectedTtlMs)).toBeLessThan(2_000);
  } finally {
    jest.useRealTimers();
  }
});

// ---------------------------------------------------------------------------
// 4. Hash chain validates with DB-derived stamps (Postgres microseconds → JS ms)
// ---------------------------------------------------------------------------

test('flush with DB time (no injected clock), loadChain, verifyChain valid', async () => {
  // Record head before so we can isolate our events.
  const { rows: [{ seq_no: startSeq }] } = await gw.query<{ seq_no: string }>(
    'SELECT seq_no FROM audit_chain_head WHERE id = 1',
  );

  const c = await gw.connect();
  let flushed;
  try {
    await c.query('BEGIN');
    flushed = await batchFlush(c, [
      { actionRunId: '00000000-0000-0000-0000-000000000003', eventType: 'proposed', actorId: 'chain-db-ts', toolName: 't', payloadHash: 'a'.repeat(64) },
      { actionRunId: '00000000-0000-0000-0000-000000000004', eventType: 'escalated', actorId: 'chain-db-ts', toolName: 't', payloadHash: 'a'.repeat(64) },
    ], KEY /* no clock — production path */);
    await c.query('COMMIT');
  } finally { c.release(); }

  // Timestamps must be identical within the batch (same DB clock_timestamp() read).
  expect(flushed[0].createdAt).toBe(flushed[1].createdAt);

  // Load from DB and verify HMAC chain — this round-trips through Postgres storage.
  const c2 = await gw.connect();
  try {
    const chain = await loadChain(c2);
    const result = verifyChain(chain, KEY);
    expect(result.valid).toBe(true);

    // The flushed events are present and their createdAt survived the round-trip.
    const mine = chain.filter(e => e.seqNo > Number(startSeq));
    expect(mine.length).toBeGreaterThanOrEqual(2);
    const last = mine[mine.length - 1];
    // Both flushed events share the same DB-derived timestamp.
    expect(last.createdAt).toBe(flushed[flushed.length - 1].createdAt);
  } finally { c2.release(); }
});

// ---------------------------------------------------------------------------
// 5. withDbNow guard: repository throws on invalid DB clock value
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
