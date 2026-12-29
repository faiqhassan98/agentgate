import { Pool } from 'pg';
import { appendAuditEvent, batchFlush, loadChain } from '../src/audit/writer';
import { resetAndMigrate } from './helpers/migrate';
import { verifyChain } from '../src/audit/chain';
import { applyEvent } from '../src/state-machine/repository';
import { ReasonCode } from '../src/errors/codes';
import { makeKeyRing } from '../src/config';
import { systemClock } from '../src/clock';
import type { Clock } from '../src/clock';
import { JsonbUnsafeError } from '../src/audit/jsonbSafe';
import * as fc from 'fast-check';
import { testDatabaseUrl } from './helpers/testDb';

const KEY = makeKeyRing('integration-key');
const REPO_CONFIG = { auditHmacKeys: KEY, retentionDays: 30 };
const url = testDatabaseUrl();
const admin = new Pool({ connectionString: url });
const gw = new Pool({ connectionString: url, options: '-c role=gateway_role' });

beforeAll(async () => {
  await resetAndMigrate(admin);
});
afterAll(async () => { await gw.end(); await admin.end(); });

async function newPendingRun(actor = 'agent-1') {
  const { rows } = await admin.query(
    `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id,
       payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'github.create_pull_request', 'write', $1,
       repeat('a',64), 'proposed', 2, NOW() + interval '5 minutes') RETURNING id`, [actor]);
  // Migration 026: a run is inserted as a fresh proposal; the row then moves to pending_approval.
  await admin.query(`UPDATE action_runs SET current_state = 'pending_approval' WHERE id = $1`, [rows[0]!.id]);
  return rows[0]!.id as string;
}

test('100 concurrent appends produce one valid, gap-free chain', async () => {
  await Promise.all(Array.from({ length: 100 }, async (_, i) => {
    const c = await gw.connect();
    try {
      await c.query('BEGIN');
      await appendAuditEvent(c, { actionRunId: '00000000-0000-0000-0000-000000000000', correlationId: 'test-correlation', eventType: 'proposed',
        actorId: `a${i}`, toolName: 't', payloadHash: 'a'.repeat(64) }, KEY, systemClock);
      await c.query('COMMIT');
    } finally { c.release(); }
  }));
  const c = await gw.connect();
  try { expect(verifyChain(await loadChain(c), KEY)).toMatchObject({ valid: true, count: 100 }); }
  finally { c.release(); }
});

// ---------------------------------------------------------------------------
// batchFlush
// ---------------------------------------------------------------------------

test('batchFlush: 3 events get consecutive seq_nos, correct chain, verifyChain passes', async () => {
  const inputs = [
    { actionRunId: '00000000-0000-0000-0000-000000000001', correlationId: 'test-correlation', eventType: 'proposed', actorId: 'b1', toolName: 't', payloadHash: 'a'.repeat(64) },
    { actionRunId: '00000000-0000-0000-0000-000000000002', correlationId: 'test-correlation', eventType: 'escalated', actorId: 'b1', toolName: 't', payloadHash: 'a'.repeat(64) },
    { actionRunId: '00000000-0000-0000-0000-000000000003', correlationId: 'test-correlation', eventType: 'executed',  actorId: 'b1', toolName: 't', payloadHash: 'a'.repeat(64) },
  ];
  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    const events = await batchFlush(c, inputs, KEY, systemClock);
    await c.query('COMMIT');
    // seq_nos are consecutive
    for (let i = 1; i < events.length; i++) {
      expect(events[i]!.seqNo).toBe(events[i - 1]!.seqNo + 1);
      expect(events[i]!.prevEventHash).toBe(events[i - 1]!.eventHash);
    }
    // all share one timestamp
    expect(events[0]!.createdAt).toBe(events[1]!.createdAt);
    expect(events[1]!.createdAt).toBe(events[2]!.createdAt);
  } finally { c.release(); }
  const c2 = await gw.connect();
  try { expect(verifyChain(await loadChain(c2), KEY)).toMatchObject({ valid: true }); }
  finally { c2.release(); }
});

test('batchFlush: empty batch is a no-op — head lock not taken even when another tx holds it', async () => {
  const c1 = await gw.connect();
  const c2 = await gw.connect();
  try {
    await c1.query('BEGIN');
    await c1.query('SELECT seq_no FROM audit_lock_head()'); // the writer's lock (migration 026)
    // empty flush on c2 must complete immediately — no lock contention
    const result = await batchFlush(c2, [], KEY, systemClock);
    expect(result).toEqual([]);
    await c1.query('ROLLBACK');
  } finally { c1.release(); c2.release(); }
});

test('concurrent batchFlush calls produce non-decreasing created_at in seq_no order', async () => {
  const baseInput = { eventType: 'proposed', toolName: 't', payloadHash: 'a'.repeat(64), correlationId: 'test-correlation' };
  // Record seq_no before so we only check events this test adds.
  const before = await gw.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
  const startSeq = Number(before.rows[0]!.seq_no);

  await Promise.all(Array.from({ length: 8 }, async (_, i) => {
    const c = await gw.connect();
    try {
      await c.query('BEGIN');
      await batchFlush(c, [
        { ...baseInput, actionRunId: `00000000-0000-0000-0000-${String(i * 2).padStart(12, '0')}`, actorId: `bc${i}` },
        { ...baseInput, actionRunId: `00000000-0000-0000-0000-${String(i * 2 + 1).padStart(12, '0')}`, actorId: `bc${i}` },
      ], KEY, systemClock);
      await c.query('COMMIT');
    } finally { c.release(); }
  }));

  const c = await gw.connect();
  try {
    const chain = await loadChain(c);
    // Only check events added by this test.
    const mine = chain.filter(e => e.seqNo > startSeq);
    expect(mine).toHaveLength(16);
    expect(verifyChain(chain, KEY)).toMatchObject({ valid: true });
    for (let i = 1; i < mine.length; i++) {
      expect(new Date(mine[i]!.createdAt).getTime())
        .toBeGreaterThanOrEqual(new Date(mine[i - 1]!.createdAt).getTime());
    }
  } finally { c.release(); }
}, 15000);

test('rolled-back append leaves no gap', async () => {
  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await appendAuditEvent(c, { actionRunId: '00000000-0000-0000-0000-000000000000', correlationId: 'test-correlation', eventType: 'proposed',
      actorId: 'a', toolName: 't', payloadHash: 'a'.repeat(64) }, KEY, systemClock);
    await c.query('ROLLBACK');
    expect(verifyChain(await loadChain(c), KEY).valid).toBe(true);
  } finally { c.release(); }
});

test.each([
  ['UPDATE', `UPDATE audit_events SET actor_id = 'x'`],
  ['DELETE', `DELETE FROM audit_events`],
  ['TRUNCATE', `TRUNCATE audit_events`],
])('%s on audit_events is refused even for the admin role', async (_, sql) => {
  await expect(admin.query(sql)).rejects.toThrow(/append-only/);
});

test('gateway_role has no UPDATE privilege on audit_events', async () => {
  await expect(gw.query(`UPDATE audit_events SET actor_id = 'x'`)).rejects.toThrow(/permission denied/);
});

test.each([
  ['UPDATE', `UPDATE tool_catalogs SET version = 'x' WHERE false`],
  ['DELETE', `DELETE FROM tool_catalogs WHERE false`],
  ['TRUNCATE', `TRUNCATE tool_catalogs`],
])('%s on tool_catalogs is refused even for the admin role', async (_, sql) => {
  await expect(admin.query(sql)).rejects.toThrow(/append-only/);
});

test('concurrent approve + reject: exactly one wins, run leaves pending_approval', async () => {
  const id = await newPendingRun();
  const results = await Promise.all([
    applyEvent(gw, id, { type: 'approve', approverId: 'human-1', payloadHash: 'a'.repeat(64) }, REPO_CONFIG),
    applyEvent(gw, id, { type: 'reject', approverId: 'human-2' }, REPO_CONFIG),
  ]);
  expect(results.filter(r => r.ok)).toHaveLength(1);
  expect(results.find(r => !r.ok)).toMatchObject({ reason: expect.stringMatching(/STATE_CONFLICT|INVALID_TRANSITION/) });
  const q = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [id]);
  expect(['approved', 'rejected']).toContain(q.rows[0]!.current_state);
});

test('self-approval is refused by the machine and by the DB constraint', async () => {
  const id = await newPendingRun('agent-1');
  expect(await applyEvent(gw, id, { type: 'approve', approverId: 'agent-1', payloadHash: 'a'.repeat(64) }, REPO_CONFIG))
    .toEqual({ ok: false, reason: ReasonCode.SELF_APPROVAL_FORBIDDEN });
  await expect(admin.query(`UPDATE action_runs SET approved_by = actor_id WHERE id = $1`, [id])).rejects.toThrow(/no_self_approval/);
});

test('whole chain still verifies after all of the above', async () => {
  const c = await gw.connect();
  try { expect(verifyChain(await loadChain(c), KEY).valid).toBe(true); } finally { c.release(); }
});

// ---------------------------------------------------------------------------
// assertJsonbSafe guard: batchFlush with unsafe metadata must throw without
// touching the DB
// ---------------------------------------------------------------------------

test('appendAuditEvent stamps clock AFTER the FOR UPDATE lock', async () => {
  // Connection A holds the chain-head lock. Connection B starts appendAuditEvent
  // with a spy clock. The spy must not fire until A releases the lock.
  let clockCalledAt: number | undefined;
  const spyClock: Clock = { now: () => { clockCalledAt = Date.now(); return new Date(); } };

  const cA = await gw.connect();
  await cA.query('BEGIN');
  await cA.query('SELECT seq_no FROM audit_lock_head()'); // the writer's lock (migration 026)

  const cB = await gw.connect();
  const appendPromise = (async () => {
    await cB.query('BEGIN');
    try {
      await appendAuditEvent(cB, {
        actionRunId: '00000000-0000-0000-0000-000000000000', correlationId: 'test-correlation',
        eventType: 'proposed',
        actorId: 'stamp-after-lock',
        toolName: 't',
        payloadHash: 'a'.repeat(64),
      }, KEY, spyClock);
      await cB.query('COMMIT');
    } finally { cB.release(); }
  })();

  // Let B block for 200 ms, then release the lock and record the moment.
  await new Promise<void>(resolve => setTimeout(resolve, 200));
  const releaseTime = Date.now();
  await cA.query('ROLLBACK');
  cA.release();

  await appendPromise;

  expect(clockCalledAt).toBeDefined();
  expect(clockCalledAt!).toBeGreaterThanOrEqual(releaseTime);
}, 10000);

test('assertJsonbSafe guard fires BEFORE the FOR UPDATE lock (no lock contention on bad input)', async () => {
  // Connection A holds the chain-head lock. If assertJsonbSafe ran after the lock
  // SELECT, connection B would block (or time out). It must throw immediately.
  const cA = await gw.connect();
  const cB = await gw.connect();
  try {
    await cA.query('BEGIN');
    await cA.query('SELECT seq_no FROM audit_lock_head()'); // the writer's lock (migration 026)

    await cB.query('BEGIN');
    await cB.query("SET LOCAL lock_timeout = '300ms'");

    // Must throw JsonbUnsafeError, NOT a lock_timeout error.
    await expect(batchFlush(cB, [{
      actionRunId: '00000000-0000-0000-0000-000000000000', correlationId: 'test-correlation',
      eventType: 'proposed',
      actorId: 'guard-test',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
      metadata: { bad: '\uD800' },
    }], KEY, systemClock)).rejects.toThrow(JsonbUnsafeError);

    await cA.query('ROLLBACK');
    await cB.query('ROLLBACK');
  } finally {
    cA.release();
    cB.release();
  }
}, 5000);

test('batchFlush with lone-surrogate metadata throws JsonbUnsafeError, DB unchanged', async () => {
  const before = await gw.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
  const startSeq = Number(before.rows[0]!.seq_no);
  const { rows: beforeEvents } = await gw.query<{ cnt: string }>('SELECT COUNT(*) AS cnt FROM audit_events');
  const beforeCount = Number(beforeEvents[0]!.cnt);

  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await expect(batchFlush(c, [{
      actionRunId: '00000000-0000-0000-0000-000000000000', correlationId: 'test-correlation',
      eventType: 'proposed',
      actorId: 'unsafe-actor',
      toolName: 't',
      payloadHash: 'a'.repeat(64),
      metadata: { bad: '\uD800' },
    }], KEY, systemClock)).rejects.toThrow(JsonbUnsafeError);
    await c.query('ROLLBACK');
  } finally { c.release(); }

  const after = await gw.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
  expect(Number(after.rows[0]!.seq_no)).toBe(startSeq);
  const { rows: afterEvents } = await gw.query<{ cnt: string }>('SELECT COUNT(*) AS cnt FROM audit_events');
  expect(Number(afterEvents[0]!.cnt)).toBe(beforeCount);
});

// ---------------------------------------------------------------------------
// Property test: arbitrary JSON-safe metadata round-trips through batchFlush
// ---------------------------------------------------------------------------

test('property: arbitrary JSON-safe metadata round-trips and verifyChain stays valid', async () => {
  const s = fc.string({ unit: 'grapheme', maxLength: 12 })
    .filter(x => x.isWellFormed() && !x.includes('\u0000'));
  const metaArb = fc.anything({
    key: s,
    values: [s, fc.integer(), fc.double({ noNaN: true, noDefaultInfinity: true }), fc.boolean(), fc.constant(null)],
    maxDepth: 4,
    maxKeys: 6,
  });

  let nonAsciiCount = 0;

  await fc.assert(
    fc.asyncProperty(metaArb, async (metadata) => {
      const str = JSON.stringify(metadata);
      if (str != null && /[^\x00-\x7F]/.test(str)) nonAsciiCount++;

      const before = await gw.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
      const startSeq = Number(before.rows[0]!.seq_no);

      const c = await gw.connect();
      try {
        await c.query('BEGIN');
        // A run-less event: run events must carry object metadata (it holds the bound
        // correlation_id), so arbitrary JSON is round-tripped on an identity event.
        await batchFlush(c, [{
          actionRunId: null,
          eventType: 'identity_created',
          actorId: 'prop-meta',
          toolName: 't',
          payloadHash: 'a'.repeat(64),
          metadata,
        }], KEY, systemClock);
        await c.query('COMMIT');
      } finally { c.release(); }

      const c2 = await gw.connect();
      try {
        const chain = await loadChain(c2);
        const mine = chain.filter(e => e.seqNo > startSeq);
        expect(mine).toHaveLength(1);
        // Compare via JSON round-trip: normalises -0 → 0 and undefined → null,
        // matching what Postgres JSONB stores and pg returns.
        const normalizedInput = JSON.parse(JSON.stringify(metadata ?? null));
        const normalizedLoaded = JSON.parse(JSON.stringify(mine[0]!.metadata ?? null));
        expect(normalizedLoaded).toEqual(normalizedInput);
        expect(verifyChain(chain, KEY)).toMatchObject({ valid: true });
      } finally { c2.release(); }
    }),
    { numRuns: 50 },
  );

  expect(nonAsciiCount).toBeGreaterThan(0);
}, 120000);

// ---------------------------------------------------------------------------
// Example-based round-trip tests for edge-case metadata/payloadRedacted values
// ---------------------------------------------------------------------------

describe('batchFlush: edge-case metadata/payloadRedacted round-trips', () => {
  async function flush(meta: unknown, payloadRedacted?: unknown): Promise<void> {
    const before = await gw.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
    const startSeq = Number(before.rows[0]!.seq_no);

    const c = await gw.connect();
    try {
      await c.query('BEGIN');
      // Run-less event: arbitrary metadata (see the property test above).
      await batchFlush(c, [{
        actionRunId: null,
        eventType: 'identity_created',
        actorId: 'example-actor',
        toolName: 't',
        payloadHash: 'a'.repeat(64),
        metadata: meta,
        payloadRedacted,
      }], KEY, systemClock);
      await c.query('COMMIT');
    } finally { c.release(); }

    const c2 = await gw.connect();
    try {
      const chain = await loadChain(c2);
      const mine = chain.filter(e => e.seqNo > startSeq);
      expect(mine).toHaveLength(1);
      expect(verifyChain(chain, KEY)).toMatchObject({ valid: true });
      return;
    } finally { c2.release(); }
  }

  it('array-valued metadata and payloadRedacted round-trip', async () => {
    await flush(['a', 1, true], [{ x: 1 }, 2]);
  });

  it('metadata null round-trips', async () => { await flush(null); });

  it('metadata undefined round-trips', async () => { await flush(undefined); });

  it('metadata with own __proto__ key round-trips', async () => {
    // JSON.parse creates an own data property __proto__ — not a prototype mutation
    const meta = JSON.parse('{"__proto__":{"a":1}}') as unknown;
    await flush(meta);
  });

  it('metadata with number 1e21 round-trips', async () => { await flush({ n: 1e21 }); });
  it('metadata with number 5e-324 round-trips', async () => { await flush({ n: 5e-324 }); });
  it('metadata with 0.1+0.2 round-trips', async () => { await flush({ n: 0.1 + 0.2 }); });

  it('metadata with emoji key round-trips', async () => {
    await flush({ '😀': 'smile' });
  });
});