import { Pool } from 'pg';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { makeKeyRing, loadConfig, GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { createApp } from '../src/app';
import { loadChain } from '../src/audit/writer';
import { verifyChain } from '../src/audit/chain';
import { ReasonCode } from '../src/errors/codes';
import {
  sweepExpiredApprovals, sweepStaleExecuting, sweepNeverClaimed,
  purgeRateCap, purgeTerminalRuns,
  type SweeperConfig,
} from '../src/sweeper';
import { applyEvent } from '../src/state-machine/repository';
import type { RepoConfig } from '../src/state-machine/repository';
import { randomUUID } from 'node:crypto';

const DB_URL   = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const AGENT_TOKEN    = 'sweeper-agent-token-32-chars-min!';
const APPROVER_TOKEN = 'sweeper-approver-tok-32chars!!!!';
const AGENT_ID       = 'swp-agent-001';
const APPROVER_ID    = 'swp-approver-001';
const AUDIT_KEY      = 'sweeper-test-audit-key-32-chars!!';
const ENC_KEY_HEX    = 'a'.repeat(64);

let admin: Pool;
let gw: Pool;
let gwLockTimeout: Pool;
let config: GatewayConfig;

const SWEEP_CFG: SweeperConfig & RepoConfig = {
  sweeperIntervalMs: 5000,
  sweeperBatchSize: 100,
  executingStaleSeconds: 60,
  auditHmacKeys: makeKeyRing(AUDIT_KEY),
  retentionDays: 30,
};

beforeAll(async () => {
  process.env.DATABASE_URL   = DB_URL;
  process.env.AGENT_ID       = AGENT_ID;
  process.env.AGENT_TOKEN    = AGENT_TOKEN;
  process.env.APPROVER_ID    = APPROVER_ID;
  process.env.APPROVER_TOKEN = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS = `k1:${AUDIT_KEY}`;
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${ENC_KEY_HEX}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'sweeper-redaction-key-32-chars!!';

  admin          = new Pool({ connectionString: DB_URL });
  gw             = new Pool({ connectionString: DB_URL, options: '-c role=gateway_role' });
  // lock_timeout=2s: if SKIP LOCKED is removed the mutation fails fast rather than hanging.
  gwLockTimeout  = new Pool({ connectionString: DB_URL, options: '-c role=gateway_role -c lock_timeout=2s' });
  config = loadConfig();
  await resetAndMigrate(admin);
});

afterAll(async () => {
  await admin.end();
  await gw.end();
  await gwLockTimeout.end();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function insertExpiredPending(actor = 'swp-agent'): Promise<{ id: string; correlationId: string }> {
  const { rows } = await admin.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES (gen_random_uuid()::text, $1, 'github.create_pull_request', 'write', $2,
             repeat('a',64), 'pending_approval', 2,
             clock_timestamp() - interval '1 second')
     RETURNING id, correlation_id`,
    [randomUUID(), actor],
  );
  const run = rows[0]!;
  return { id: run.id, correlationId: run.correlation_id };
}

// claimed (default true): the executor has claimed the run (execution_claimed_at set), so a
// stale run is an in-flight call with an unknown outcome. claimed=false means it never ran.
async function insertExecutingRun(
  opts: { stale: boolean; actor?: string; claimed?: boolean } = { stale: true },
): Promise<string> {
  const updatedAt = opts.stale
    ? `clock_timestamp() - interval '${SWEEP_CFG.executingStaleSeconds + 10} seconds'`
    : `clock_timestamp()`;
  const claimedAt = (opts.claimed ?? true) ? updatedAt : 'NULL';
  const { rows } = await admin.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, updated_at, execution_claimed_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'github.create_pull_request', 'write', $1,
             repeat('a',64), 'executing', 2, ${updatedAt}, ${claimedAt})
     RETURNING id`,
    [opts.actor ?? 'swp-exec-actor'],
  );
  return rows[0]!.id;
}

async function countAuditEvents(runId: string, eventType: string): Promise<number> {
  const { rows } = await gw.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM audit_events WHERE action_run_id = $1 AND event_type = $2`,
    [runId, eventType],
  );
  return Number(rows[0]!.cnt);
}

async function getRunState(id: string): Promise<string | null> {
  const { rows } = await admin.query<{ current_state: string }>(
    `SELECT current_state FROM action_runs WHERE id = $1`,
    [id],
  );
  return rows[0]?.current_state ?? null;
}

// ---------------------------------------------------------------------------
// 1. Sweeper skips locked row; releases → exactly one expired audit event
// ---------------------------------------------------------------------------

test('sweeper skips locked row; after unlock exactly one expired event', async () => {
  const { id } = await insertExpiredPending();

  // Hold an exclusive lock on the row in a separate transaction.
  const locker = await admin.connect();
  await locker.query('BEGIN');
  await locker.query('SELECT id FROM action_runs WHERE id = $1 FOR UPDATE', [id]);

  // Sweep should skip this row (SKIP LOCKED) and expire 0 runs.
  // gwLockTimeout has lock_timeout=2s: if SKIP LOCKED is removed, the mutation fails fast.
  const skipped = await sweepExpiredApprovals(gwLockTimeout, SWEEP_CFG);
  expect(skipped).toBe(0);

  // Release the lock.
  await locker.query('ROLLBACK');
  locker.release();

  // Now sweep should process and expire the run.
  const expired = await sweepExpiredApprovals(gw, SWEEP_CFG);
  expect(expired).toBe(1);

  // Exactly one expired audit event.
  expect(await countAuditEvents(id, 'expired')).toBe(1);
});

// ---------------------------------------------------------------------------
// 2. Two concurrent sweepers: each run has exactly one expired event
// ---------------------------------------------------------------------------

test('two concurrent sweepers over 50 runs: exactly one expired audit event per run', async () => {
  const runs = await Promise.all(
    Array.from({ length: 50 }, () => insertExpiredPending()),
  );
  const ids = runs.map(r => r.id);

  const [c1, c2] = await Promise.all([
    sweepExpiredApprovals(gw, SWEEP_CFG),
    sweepExpiredApprovals(gw, SWEEP_CFG),
  ]);
  expect(c1 + c2).toBe(50);

  // Each run has exactly one expired event.
  for (const id of ids) {
    expect(await countAuditEvents(id, 'expired')).toBe(1);
  }

  // Audit chain is valid after concurrent writes.
  const c = await gw.connect();
  try {
    expect(verifyChain(await loadChain(c), SWEEP_CFG.auditHmacKeys).valid).toBe(true);
  } finally {
    c.release();
  }
}, 30000);

// ---------------------------------------------------------------------------
// 3. Poison pill: per-run SAVEPOINT isolation — good runs still expire
// ---------------------------------------------------------------------------

test('poison pill trigger: two good runs expire despite one throwing run', async () => {
  // Create a BEFORE UPDATE trigger that raises for actor_id LIKE 'poison-pill-%'.
  await admin.query(`
    CREATE OR REPLACE FUNCTION raise_for_poison_pill()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.actor_id LIKE 'poison-pill-%' OR OLD.actor_id LIKE 'poison-pill-%' THEN
        RAISE EXCEPTION 'poison pill actor blocked';
      END IF;
      RETURN NEW;
    END;
    $$
  `);
  await admin.query(`
    CREATE TRIGGER trig_poison_pill
    BEFORE UPDATE ON action_runs
    FOR EACH ROW EXECUTE FUNCTION raise_for_poison_pill()
  `);

  try {
    const good1 = await insertExpiredPending('good-actor-1');
    const good2 = await insertExpiredPending('good-actor-2');
    const poison = await insertExpiredPending('poison-pill-actor');

    const count = await sweepExpiredApprovals(gw, SWEEP_CFG);
    // Good runs expired; poison pill threw (SAVEPOINT rollback) and was skipped.
    expect(count).toBe(2);

    // Good runs are expired.
    expect(await getRunState(good1.id)).toBe('expired');
    expect(await getRunState(good2.id)).toBe('expired');
    // Poison pill run still pending_approval.
    expect(await getRunState(poison.id)).toBe('pending_approval');
  } finally {
    await admin.query('DROP TRIGGER IF EXISTS trig_poison_pill ON action_runs');
    await admin.query('DROP FUNCTION IF EXISTS raise_for_poison_pill()');
  }
});

// ---------------------------------------------------------------------------
// 4. Stale executing run → outcome_unknown
// ---------------------------------------------------------------------------

test('stale executing run transitions to outcome_unknown', async () => {
  const id = await insertExecutingRun({ stale: true });

  const count = await sweepStaleExecuting(gw, SWEEP_CFG);
  expect(count).toBeGreaterThanOrEqual(1);

  expect(await getRunState(id)).toBe('outcome_unknown');
  expect(await countAuditEvents(id, 'outcome_unknown')).toBe(1);
});

test('non-expired pending run is NOT swept by sweepExpiredApprovals', async () => {
  // Insert a run with TTL 10 minutes in the future.
  const { rows } = await admin.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES (gen_random_uuid()::text, $1, 'github.create_pull_request', 'write', 'swp-nonexp',
             repeat('a',64), 'pending_approval', 2,
             clock_timestamp() + interval '10 minutes')
     RETURNING id, correlation_id`,
    [randomUUID()],
  );
  const { id } = rows[0]!;

  await sweepExpiredApprovals(gw, SWEEP_CFG);
  // Run must still be pending_approval — TTL has not expired.
  expect(await getRunState(id)).toBe('pending_approval');
});

test('non-stale executing run is NOT marked outcome_unknown', async () => {
  const id = await insertExecutingRun({ stale: false });

  const count = await sweepStaleExecuting(gw, SWEEP_CFG);
  // This specific run should not be touched.
  expect(await getRunState(id)).toBe('executing');
  expect(await countAuditEvents(id, 'outcome_unknown')).toBe(0);
  void count;
});

// ---------------------------------------------------------------------------
// 4b. Executing but never claimed → failed NOT_EXECUTED
// ---------------------------------------------------------------------------

async function lastEventOf(id: string) {
  const { rows } = await admin.query<{ event_type: string; metadata: Record<string, unknown> }>(
    `SELECT event_type, metadata FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no DESC LIMIT 1`,
    [id],
  );
  return rows[0];
}

describe('sweepNeverClaimed', () => {
  test('stale unclaimed executing run → failed with NOT_EXECUTED (not outcome_unknown)', async () => {
    const id = await insertExecutingRun({ stale: true, claimed: false });

    // The outcome_unknown sweep must not touch it: the call never started.
    await sweepStaleExecuting(gw, SWEEP_CFG);
    expect(await getRunState(id)).toBe('executing');

    expect(await sweepNeverClaimed(gw, SWEEP_CFG)).toBeGreaterThanOrEqual(1);
    expect(await getRunState(id)).toBe('failed');
    const ev = await lastEventOf(id);
    expect(ev?.event_type).toBe('failed');
    expect(ev?.metadata['reason']).toBe(ReasonCode.NOT_EXECUTED);
    expect(ev?.metadata['source']).toBe('stale_sweeper');
  });

  test('fresh unclaimed executing run (waiting in the queue) is left alone', async () => {
    const id = await insertExecutingRun({ stale: false, claimed: false });
    await sweepNeverClaimed(gw, SWEEP_CFG);
    expect(await getRunState(id)).toBe('executing');
  });

  test('stale claimed executing run → outcome_unknown, never NOT_EXECUTED', async () => {
    const id = await insertExecutingRun({ stale: true, claimed: true });
    await sweepNeverClaimed(gw, SWEEP_CFG);
    expect(await getRunState(id)).toBe('executing');
    await sweepStaleExecuting(gw, SWEEP_CFG);
    expect(await getRunState(id)).toBe('outcome_unknown');
  });

  test('race: a worker holding the row lock and then claiming it → sweeper never fails it', async () => {
    const id = await insertExecutingRun({ stale: true, claimed: false });

    // Simulate the executor's claim transaction: lock the row, set execution_claimed_at.
    const worker = await admin.connect();
    try {
      await worker.query('BEGIN');
      await worker.query(`SELECT id FROM action_runs WHERE id = $1 FOR UPDATE`, [id]);

      // SKIP LOCKED: the sweeper passes over the locked row instead of waiting or failing it.
      await sweepNeverClaimed(gwLockTimeout, SWEEP_CFG);
      expect(await getRunState(id)).toBe('executing');

      await worker.query(
        `UPDATE action_runs SET execution_claimed_at = clock_timestamp(), updated_at = clock_timestamp()
          WHERE id = $1`, [id],
      );
      await worker.query('COMMIT');
    } finally {
      worker.release();
    }

    await sweepNeverClaimed(gw, SWEEP_CFG);
    await sweepStaleExecuting(gw, SWEEP_CFG);
    expect(await getRunState(id)).toBe('executing');
    expect(await countAuditEvents(id, 'failed')).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 5. retention_delete_at set after expiry
// ---------------------------------------------------------------------------

test('retention_delete_at is set when a run is expired by the sweeper', async () => {
  const { id } = await insertExpiredPending();
  await sweepExpiredApprovals(gw, SWEEP_CFG);

  const { rows } = await admin.query<{ retention_delete_at: Date | null }>(
    `SELECT retention_delete_at FROM action_runs WHERE id = $1`,
    [id],
  );
  expect(rows[0]?.retention_delete_at).not.toBeNull();
});

// ---------------------------------------------------------------------------
// 6. rate_cap purge
// ---------------------------------------------------------------------------

test('purgeRateCap deletes rows older than 1 hour', async () => {
  await admin.query(
    `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
     VALUES
       ('swp-purge-actor', 'tool1', clock_timestamp() - interval '2 hours', 1),
       ('swp-purge-actor', 'tool1', clock_timestamp() - interval '90 minutes', 1),
       ('swp-purge-actor', 'tool1', clock_timestamp() - interval '30 minutes', 1)
     ON CONFLICT DO NOTHING`,
  );

  const deleted = await purgeRateCap(gw, 100);
  expect(deleted).toBeGreaterThanOrEqual(2);

  // The recent row should still exist.
  const { rows } = await admin.query(
    `SELECT 1 FROM rate_cap WHERE actor_id = 'swp-purge-actor' AND window_start >= clock_timestamp() - interval '1 hour'`,
  );
  expect(rows.length).toBeGreaterThanOrEqual(1);
});

// ---------------------------------------------------------------------------
// 7. purgeTerminalRuns: purges past-retention, leaves outcome_unknown
// ---------------------------------------------------------------------------

test('purgeTerminalRuns purges past-retention terminal runs but never outcome_unknown', async () => {
  // Insert a past-retention expired run.
  const { rows: expiredRows } = await admin.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, retention_delete_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'test', 'read', 'purge-actor',
             repeat('a',64), 'expired', 1, clock_timestamp() - interval '1 day')
     RETURNING id`,
  );
  const expiredId = expiredRows[0]!.id;

  // Insert an outcome_unknown run with old retention_delete_at.
  const { rows: unknownRows } = await admin.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, retention_delete_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'test', 'read', 'purge-actor',
             repeat('a',64), 'outcome_unknown', 1, clock_timestamp() - interval '1 day')
     RETURNING id`,
  );
  const unknownId = unknownRows[0]!.id;

  const deleted = await purgeTerminalRuns(gw, 30, 100);
  expect(deleted).toBeGreaterThanOrEqual(1);

  // expired run should be gone.
  const { rows: expiredCheck } = await admin.query(
    `SELECT 1 FROM action_runs WHERE id = $1`, [expiredId],
  );
  expect(expiredCheck.length).toBe(0);

  // outcome_unknown run should still exist.
  const { rows: unknownCheck } = await admin.query(
    `SELECT 1 FROM action_runs WHERE id = $1`, [unknownId],
  );
  expect(unknownCheck.length).toBe(1);
});

// ---------------------------------------------------------------------------
// 7b. purgeTerminalRuns: a receipt or quorum votes don't block the purge
// ---------------------------------------------------------------------------

async function insertPastRetention(state: string): Promise<{ id: string; correlationId: string }> {
  const { rows } = await admin.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, retention_delete_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'test', 'write', 'purge-actor',
             repeat('a',64), $1, 3, clock_timestamp() - interval '1 day')
     RETURNING id, correlation_id`,
    [state],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id };
}

test('purgeTerminalRuns purges runs that have a receipt or quorum votes; the receipt outlives the run', async () => {
  const withReceipt = await insertPastRetention('rejected');
  await admin.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id)
     VALUES ($1, 'rejected', '{"v":1}'::jsonb, 'sig', 'k1')`,
    [withReceipt.correlationId],
  );
  const withVotes = await insertPastRetention('executed');
  await admin.query(
    `INSERT INTO quorum_votes (action_run_id, approver_id, via, payload_hash)
     VALUES ($1, 'approver-a', 'ui', repeat('a',64)), ($1, 'approver-b', 'slack', repeat('a',64))`,
    [withVotes.id],
  );
  const plain = await insertPastRetention('expired');
  const unknown = await insertPastRetention('outcome_unknown');

  // Before the fix this threw 23503 (foreign_key_violation) and purged nothing.
  await purgeTerminalRuns(gw, 30, 100);

  const left = await admin.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE id = ANY($1::uuid[])`,
    [[withReceipt.id, withVotes.id, plain.id, unknown.id]],
  );
  expect(left.rows.map(r => r.id)).toEqual([unknown.id]);

  // The receipt stays (immutable, like the audit log); the votes go with their run.
  const receipt = await admin.query(`SELECT 1 FROM approval_receipts WHERE correlation_id = $1`, [withReceipt.correlationId]);
  expect(receipt.rows.length).toBe(1);
  const votes = await admin.query(`SELECT 1 FROM quorum_votes WHERE action_run_id = $1`, [withVotes.id]);
  expect(votes.rows.length).toBe(0);
});

test('every foreign key that references action_runs lets a run be purged', async () => {
  // Any new table pointing at action_runs must cascade (or not reference it),
  // or one row of it would make purgeTerminalRuns fail its whole batch.
  const { rows } = await admin.query<{ table: string; confdeltype: string }>(
    `SELECT conrelid::regclass::text AS table, confdeltype
       FROM pg_constraint
      WHERE contype = 'f' AND confrelid = 'action_runs'::regclass
      ORDER BY 1`,
  );
  expect(rows).toEqual([{ table: 'quorum_votes', confdeltype: 'c' }]);
});

// ---------------------------------------------------------------------------
// 8. API: GET /approval/:id returns 200 with status outcome_unknown
// ---------------------------------------------------------------------------

describe('API surface for outcome_unknown', () => {
  let app: ReturnType<typeof createApp>;
  const catalog = loadCatalog(FIXTURES_CATALOG).catalog;

  beforeAll(() => {
    app = createApp(config, gw, catalog);
  });

  async function insertOutcomeUnknown(): Promise<{ id: string; correlationId: string }> {
    const { rows } = await admin.query<{ id: string; correlation_id: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, current_state, risk_tier)
       VALUES (gen_random_uuid()::text, $1, 'github.create_pull_request', 'write', $2,
               repeat('a',64), 'outcome_unknown', 2)
       RETURNING id, correlation_id`,
      [randomUUID(), AGENT_ID],
    );
    return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id };
  }

  test('GET /approval/:id returns 200 with status outcome_unknown', async () => {
    const { correlationId } = await insertOutcomeUnknown();
    const res = await request(app)
      .get(`/approval/${correlationId}`)
      .set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('outcome_unknown');
  });

  test('POST /approval/:id/approve on outcome_unknown returns 409 OUTCOME_UNKNOWN', async () => {
    const { correlationId } = await insertOutcomeUnknown();
    const res = await request(app)
      .post(`/approval/${correlationId}/approve`)
      .set('Authorization', `Bearer ${APPROVER_TOKEN}`)
      .send({ binding_hash: 'a'.repeat(64) });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.OUTCOME_UNKNOWN);
  });

  test('idempotent replay of outcome_unknown returns outcome_unknown status', async () => {
    // Insert an outcome_unknown run with a known idempotency key.
    const idemKey = `swp-idem-${randomUUID()}`;
    await admin.query(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, current_state, risk_tier)
       VALUES ($1, gen_random_uuid()::text, 'github.create_pull_request', 'write', $2,
               repeat('a',64), 'outcome_unknown', 2)`,
      [idemKey, AGENT_ID],
    );

    // The GET status should reflect outcome_unknown.
    const { rows: found } = await admin.query<{ correlation_id: string }>(
      `SELECT correlation_id FROM action_runs WHERE idempotency_key = $1`, [idemKey],
    );
    const correlationId = found[0]!.correlation_id;

    const res = await request(app)
      .get(`/approval/${correlationId}`)
      .set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('outcome_unknown');
  });

  test('expired-by-sweeper run: GET returns expired status', async () => {
    const { id, correlationId } = await insertExpiredPending(AGENT_ID);
    await sweepExpiredApprovals(gw, SWEEP_CFG);

    const res = await request(app)
      .get(`/approval/${correlationId}`)
      .set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('expired');
    void id;
  });

  test('approve on expired-by-sweeper run returns 409', async () => {
    const { correlationId } = await insertExpiredPending(AGENT_ID);
    await sweepExpiredApprovals(gw, SWEEP_CFG);

    const res = await request(app)
      .post(`/approval/${correlationId}/approve`)
      .set('Authorization', `Bearer ${APPROVER_TOKEN}`)
      .send({ binding_hash: 'a'.repeat(64) });
    expect(res.status).toBe(409);
  });
});

// ---------------------------------------------------------------------------
// 9. Late execution audit event has { late: true } in metadata
// ---------------------------------------------------------------------------

async function insertExecutingWithPayload(): Promise<string> {
  const { rows } = await admin.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, updated_at, execution_claimed_at, payload_encrypted)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text,
             'github.create_pull_request', 'write', 'swp-pay-actor',
             repeat('a',64), 'executing', 2,
             clock_timestamp() - make_interval(secs => $1),
             clock_timestamp() - make_interval(secs => $1),
             decode('deadbeef', 'hex'))
     RETURNING id`,
    [SWEEP_CFG.executingStaleSeconds + 10],
  );
  return rows[0]!.id;
}

test('late execution_succeeded on outcome_unknown writes audit event with late:true', async () => {
  const id = await insertExecutingRun({ stale: true });
  await sweepStaleExecuting(gw, SWEEP_CFG);
  expect(await getRunState(id)).toBe('outcome_unknown');

  await applyEvent(gw, id, { type: 'execution_succeeded' }, SWEEP_CFG);

  const { rows } = await gw.query<{ metadata: Record<string, unknown> }>(
    `SELECT metadata FROM audit_events WHERE action_run_id = $1 AND event_type = 'executed'`,
    [id],
  );
  expect(rows.length).toBe(1);
  expect(rows[0]!.metadata.late).toBe(true);
});

test('normal executing + execution_succeeded does NOT inject late:true', async () => {
  const id = await insertExecutingRun({ stale: false });
  await applyEvent(gw, id, { type: 'execution_succeeded' }, SWEEP_CFG);

  const { rows } = await gw.query<{ metadata: Record<string, unknown> }>(
    `SELECT metadata FROM audit_events WHERE action_run_id = $1 AND event_type = 'executed'`,
    [id],
  );
  expect(rows.length).toBe(1);
  expect(rows[0]!.metadata.late).toBeUndefined();
});

// ---------------------------------------------------------------------------
// 10. payload_encrypted is NULL after mark_stale
// ---------------------------------------------------------------------------

test('payload_encrypted is NULL after sweepStaleExecuting (mark_stale)', async () => {
  const id = await insertExecutingWithPayload();

  const { rows: before } = await admin.query<{ payload_encrypted: Buffer | null }>(
    `SELECT payload_encrypted FROM action_runs WHERE id = $1`, [id],
  );
  expect(before[0]!.payload_encrypted).not.toBeNull();

  await sweepStaleExecuting(gw, SWEEP_CFG);

  const { rows: after } = await admin.query<{ payload_encrypted: Buffer | null }>(
    `SELECT payload_encrypted FROM action_runs WHERE id = $1`, [id],
  );
  expect(after[0]!.payload_encrypted).toBeNull();
});

// ---------------------------------------------------------------------------
// 11. retention_delete_at is set for every terminal path
// ---------------------------------------------------------------------------

async function insertProposedRun(): Promise<string> {
  const { rows } = await admin.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text,
             'github.create_pull_request', 'write', 'swp-ret-actor',
             repeat('a',64), 'proposed', 2)
     RETURNING id`,
  );
  return rows[0]!.id;
}

test('rejected run gets retention_delete_at set', async () => {
  const { id } = await insertExpiredPending();
  await applyEvent(gw, id, { type: 'reject', approverId: APPROVER_ID }, SWEEP_CFG);

  const { rows } = await admin.query<{ retention_delete_at: Date | null }>(
    `SELECT retention_delete_at FROM action_runs WHERE id = $1`, [id],
  );
  expect(rows[0]?.retention_delete_at).not.toBeNull();
});

test('blocked run gets retention_delete_at set', async () => {
  const id = await insertProposedRun();
  await applyEvent(gw, id, { type: 'policy_block', reason: ReasonCode.BLOCKED_DESTRUCTIVE }, SWEEP_CFG);

  const { rows } = await admin.query<{ retention_delete_at: Date | null }>(
    `SELECT retention_delete_at FROM action_runs WHERE id = $1`, [id],
  );
  expect(rows[0]?.retention_delete_at).not.toBeNull();
});

test('executed run gets retention_delete_at set', async () => {
  const id = await insertExecutingRun({ stale: false });
  await applyEvent(gw, id, { type: 'execution_succeeded' }, SWEEP_CFG);

  const { rows } = await admin.query<{ retention_delete_at: Date | null }>(
    `SELECT retention_delete_at FROM action_runs WHERE id = $1`, [id],
  );
  expect(rows[0]?.retention_delete_at).not.toBeNull();
});

test('non-terminal run does NOT get retention_delete_at', async () => {
  const id = await insertExecutingRun({ stale: false });

  const { rows } = await admin.query<{ retention_delete_at: Date | null }>(
    `SELECT retention_delete_at FROM action_runs WHERE id = $1`, [id],
  );
  expect(rows[0]?.retention_delete_at).toBeNull();
});

// ---------------------------------------------------------------------------
// 12. Performance: 200 expired runs + concurrent propose() calls
// ---------------------------------------------------------------------------

describe('Performance: sweeper over 200 runs with concurrent propose', () => {
  let perfApp: ReturnType<typeof createApp>;

  beforeAll(() => {
    const catalog = loadCatalog(FIXTURES_CATALOG).catalog;
    perfApp = createApp(config, gw, catalog);
  });

  test('propose latency stays below 500 ms while sweeping 200 expired runs', async () => {
    await Promise.all(Array.from({ length: 200 }, () => insertExpiredPending()));

    const latencies: number[] = [];

    const sweepPromise = sweepExpiredApprovals(gw, { ...SWEEP_CFG, sweeperBatchSize: 200 });

    const proposePromises = Array.from({ length: 10 }, async () => {
      const t0 = performance.now();
      await request(perfApp)
        .post('/actions')
        .set('Authorization', `Bearer ${AGENT_TOKEN}`)
        .send({ idempotency_key: randomUUID(), tool_name: 'test_write', payload: { x: 1 } });
      latencies.push(performance.now() - t0);
    });

    await Promise.all([sweepPromise, ...proposePromises]);

    const maxLatency = Math.max(...latencies);
    expect(maxLatency).toBeLessThan(500);
  }, 60_000);
});
