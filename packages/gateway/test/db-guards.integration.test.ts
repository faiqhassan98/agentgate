/**
 * Integration tests for the DB-level security triggers added in migration 013.
 *
 * Tests:
 *  - DELETE trigger: only purgeable terminal rows with elapsed retention window
 *    may be deleted; outcome_unknown is never deletable.
 *  - UPDATE trigger: immutable columns cannot be changed; illegal state
 *    transitions are blocked; legal transitions pass.
 *  - Reconcile: reconcileRunsWithChain returns empty on clean flows; detects
 *    out-of-band state changes (made via session_replication_role bypass).
 *  - Guard: agentgate_app role cannot SET session_replication_role.
 */

import { Pool } from 'pg';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { applyEvent } from '../src/state-machine/repository';
import { reconcileRunsWithChain } from '../src/audit/reconcile';
import { makeKeyRing } from '../src/config';

const DB_URL = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const APP_PASS = 'test-app-password-not-for-prod';

const KEY = makeKeyRing('guards-key');
const REPO_CONFIG = { auditHmacKeys: KEY, retentionDays: 30 };

// Admin pool — superuser
const admin = new Pool({ connectionString: DB_URL });

// App pool — connects as agentgate_app
const appUrl = DB_URL.replace(/postgres:\/\/[^@]+@/, `postgres://agentgate_app:${APP_PASS}@`);
let appPool: Pool;

beforeAll(async () => {
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app PASSWORD '${APP_PASS}'`);
  appPool = new Pool({ connectionString: appUrl });
});
afterAll(async () => {
  if (appPool) await appPool.end();
  await admin.end();
});

// Helper: insert a run directly as admin, bypassing triggers
async function seedRun(state: string, opts: {
  retentionDeleteAt?: string | null;
  ttlPast?: boolean;
} = {}): Promise<string> {
  const retentionSql = opts.retentionDeleteAt !== undefined
    ? `'${opts.retentionDeleteAt}'::timestamptz`
    : 'NULL';
  const ttlSql = opts.ttlPast
    ? `clock_timestamp() - interval '1 second'`
    : `clock_timestamp() + interval '5 minutes'`;

  const { rows } = await admin.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text,
             'test_tool', 'write', 'actor-1',
             repeat('a', 64), $1, 2, ${ttlSql})
     RETURNING id`,
    [state],
  );
  return rows[0].id;
}

// Helper: bypass triggers with session_replication_role = replica
async function triggerBypass(sql: string, params: unknown[] = []): Promise<void> {
  const client = await admin.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL session_replication_role = replica');
    await client.query(sql, params);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

// ---------------------------------------------------------------------------
// DELETE trigger
// ---------------------------------------------------------------------------

describe('DELETE trigger: chk_action_runs_delete', () => {
  it('outcome_unknown: delete is always blocked', async () => {
    const id = await seedRun('outcome_unknown', { retentionDeleteAt: 'epoch' });
    await expect(admin.query(`DELETE FROM action_runs WHERE id = $1`, [id]))
      .rejects.toThrow(/outcome_unknown may not be deleted/);
  });

  it('pending_approval: delete is blocked (non-terminal)', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(`DELETE FROM action_runs WHERE id = $1`, [id]))
      .rejects.toThrow(/illegal delete/);
  });

  it('executed with future retention_delete_at: delete is blocked', async () => {
    const id = await seedRun('executed');
    await admin.query(
      `UPDATE action_runs SET retention_delete_at = clock_timestamp() + interval '30 days' WHERE id = $1`, [id]);
    await expect(admin.query(`DELETE FROM action_runs WHERE id = $1`, [id]))
      .rejects.toThrow(/illegal delete/);
  });

  it('executed with past retention_delete_at: delete succeeds', async () => {
    const id = await seedRun('executed');
    await admin.query(
      `UPDATE action_runs SET retention_delete_at = clock_timestamp() - interval '1 second' WHERE id = $1`, [id]);
    await expect(admin.query(`DELETE FROM action_runs WHERE id = $1`, [id])).resolves.toBeDefined();
    const { rows } = await admin.query(`SELECT id FROM action_runs WHERE id = $1`, [id]);
    expect(rows.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// UPDATE trigger: immutable columns
// ---------------------------------------------------------------------------

describe('UPDATE trigger: immutable columns', () => {
  it('changing payload_hash is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET payload_hash = repeat('b', 64) WHERE id = $1`, [id],
    )).rejects.toThrow(/immutable column/);
  });

  it('changing tool_name is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET tool_name = 'other_tool' WHERE id = $1`, [id],
    )).rejects.toThrow(/immutable column/);
  });

  it('changing actor_id is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET actor_id = 'evil-actor' WHERE id = $1`, [id],
    )).rejects.toThrow(/immutable column/);
  });

  it('changing catalog_version is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET catalog_version = 'injected-v9' WHERE id = $1`, [id],
    )).rejects.toThrow(/immutable column/);
  });

  it('changing correlation_id is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET correlation_id = $2 WHERE id = $1`, [id, randomUUID()],
    )).rejects.toThrow(/immutable column/);
  });

  it('changing created_at is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET created_at = '2000-01-01' WHERE id = $1`, [id],
    )).rejects.toThrow(/immutable column/);
  });

  it('setting payload_encrypted to non-NULL bytes is blocked (NULL→bytes)', async () => {
    const id = await seedRun('pending_approval');
    // First null it out via bypass, then try to restore
    await triggerBypass(`UPDATE action_runs SET payload_encrypted = NULL WHERE id = $1`, [id]);
    await expect(admin.query(
      `UPDATE action_runs SET payload_encrypted = decode('deadbeef', 'hex') WHERE id = $1`, [id],
    )).rejects.toThrow(/payload_encrypted may only be changed to NULL/);
  });

  it('setting payload_encrypted to NULL is allowed (bytes→NULL)', async () => {
    const id = await seedRun('pending_approval');
    // Insert with encrypted bytes via bypass so we can test setting to NULL
    await triggerBypass(
      `UPDATE action_runs SET payload_encrypted = decode('deadbeef', 'hex') WHERE id = $1`, [id]);
    await expect(admin.query(
      `UPDATE action_runs SET payload_encrypted = NULL WHERE id = $1`, [id],
    )).resolves.toBeDefined();
  });
});

// ---------------------------------------------------------------------------
// UPDATE trigger: state transitions
// ---------------------------------------------------------------------------

describe('UPDATE trigger: state transitions', () => {
  it('illegal transition: pending_approval → blocked is blocked', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET current_state = 'blocked' WHERE id = $1`, [id],
    )).rejects.toThrow(/illegal transition/);
  });

  it('illegal transition: out of terminal state executed is blocked', async () => {
    const id = await seedRun('executed');
    await expect(admin.query(
      `UPDATE action_runs SET current_state = 'failed' WHERE id = $1`, [id],
    )).rejects.toThrow(/terminal state/);
  });

  it('legal transition: proposed → pending_approval is allowed', async () => {
    const id = await seedRun('proposed');
    await expect(admin.query(
      `UPDATE action_runs SET current_state = 'pending_approval' WHERE id = $1`, [id],
    )).resolves.toBeDefined();
    const { rows } = await admin.query(`SELECT current_state FROM action_runs WHERE id = $1`, [id]);
    expect(rows[0].current_state).toBe('pending_approval');
  });

  it('legal transition: pending_approval → rejected is allowed', async () => {
    const id = await seedRun('pending_approval');
    await expect(admin.query(
      `UPDATE action_runs SET current_state = 'rejected', retention_delete_at = clock_timestamp() + interval '30 days' WHERE id = $1`, [id],
    )).resolves.toBeDefined();
  });

  it('legal transition: outcome_unknown → executed is allowed', async () => {
    const id = await seedRun('outcome_unknown');
    await expect(admin.query(
      `UPDATE action_runs SET current_state = 'executed', retention_delete_at = clock_timestamp() + interval '30 days' WHERE id = $1`, [id],
    )).resolves.toBeDefined();
  });

  it('agentgate_app cannot SET session_replication_role = replica', async () => {
    await expect(appPool.query(`SET session_replication_role = replica`))
      .rejects.toThrow(/must be superuser|permission denied|insufficient privilege/i);
  });
});

// ---------------------------------------------------------------------------
// Reconcile: reconcileRunsWithChain
// ---------------------------------------------------------------------------

describe('reconcileRunsWithChain', () => {
  it('no mismatches after a normal flow with a mismatch event appended after last transition', async () => {
    // Propose + policy_allow → executing, then append an idempotency_mismatch
    // (non-state-changing event).  Reconcile must see no discrepancy.
    const { rows: inserted } = await admin.query<{ id: string; correlation_id: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, current_state, risk_tier, ttl_expires_at)
       VALUES (gen_random_uuid()::text, gen_random_uuid()::text,
               'test_tool', 'write', 'actor-reconcile',
               repeat('a', 64), 'proposed', 2, clock_timestamp() + interval '5 minutes')
       RETURNING id, correlation_id`,
    );
    const runId = inserted[0].id;

    // Transition to executing via applyEvent
    await applyEvent(admin, runId, { type: 'policy_allow' }, REPO_CONFIG);

    // Append a non-state-changing audit event (mimicking idempotency_mismatch)
    const client = await admin.connect();
    try {
      await client.query('BEGIN');
      const { rows: headRows } = await client.query(
        `SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE`,
      );
      const head = headRows[0];
      const nextSeq = Number(head.seq_no) + 1;
      await client.query(
        `INSERT INTO audit_events
           (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
            metadata, prev_event_hash, event_hash, hmac_key_id, hash_version, created_at)
         VALUES ($1, $2, 'idempotency_mismatch', 'actor-reconcile', 'test_tool',
                 repeat('a',64), '{"reason":"test"}'::jsonb, $3, repeat('c',64), 'guards-key', 1,
                 clock_timestamp())`,
        [nextSeq, runId, head.event_hash],
      );
      await client.query(
        `UPDATE audit_chain_head SET seq_no = $1, event_hash = repeat('c',64) WHERE id = 1`,
        [nextSeq],
      );
      await client.query('COMMIT');
    } finally {
      client.release();
    }

    const c = await admin.connect();
    try {
      const mismatches = await reconcileRunsWithChain(c);
      const myMismatch = mismatches.filter(r => r.runId === runId);
      expect(myMismatch).toHaveLength(0);
    } finally { c.release(); }
  });

  it('detects out-of-band state change (trigger bypass)', async () => {
    const { rows: inserted } = await admin.query<{ id: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, current_state, risk_tier, ttl_expires_at)
       VALUES (gen_random_uuid()::text, gen_random_uuid()::text,
               'test_tool', 'write', 'actor-tamper',
               repeat('a', 64), 'proposed', 2, clock_timestamp() + interval '5 minutes')
       RETURNING id`,
    );
    const runId = inserted[0].id;

    // Transition via applyEvent so there's an audit event with to='executing'
    await applyEvent(admin, runId, { type: 'policy_allow' }, REPO_CONFIG);

    // Now bypass the trigger and change state without writing an audit event
    await triggerBypass(
      `UPDATE action_runs SET current_state = 'failed',
         retention_delete_at = clock_timestamp() + interval '30 days'
       WHERE id = $1`,
      [runId],
    );

    const c = await admin.connect();
    try {
      const mismatches = await reconcileRunsWithChain(c);
      const myMismatch = mismatches.filter(r => r.runId === runId);
      expect(myMismatch).toHaveLength(1);
      expect(myMismatch[0].runState).toBe('failed');
      expect(myMismatch[0].lastAuditTo).toBe('executing');
    } finally { c.release(); }
  });
});
