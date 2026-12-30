/**
 * Migration 026: the database rules that hold against the agentgate_app login
 * (no keys), and the upgrade itself.
 *
 *  - INSERT: a new run is a fresh proposal; a deleted run's id or correlation_id
 *    can't be used again.
 *  - UPDATE: terminal_at is set by the database; retention_delete_at is set once,
 *    in a terminal transition, not before the retention floor; id is immutable;
 *    execution_claimed_at and result_expires_at are set once.
 *  - DELETE: not before terminal_at + the floor, whatever retention_delete_at says.
 *  - retention_policy and audit_binding_cutoff are read-only for the gateway.
 *  - audit_events: one execution_claimed per run; every run event names its correlation_id.
 *  - approval_receipts: a receipt must name its own decision event; one receipt per decision.
 *  - No TEMP tables or objects in public for the gateway; trigger functions pin search_path.
 *  - Upgrade from 025: aborts on duplicate receipts; cutoff = chain head; terminal_at backfilled.
 *  - Startup (built server): refuses RETENTION_DAYS below the floor, and a schema without 026.
 */
import { Pool } from 'pg';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate, applyMigration } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';
import { seedRun } from './helpers/seedRuns';
import { insertRawEvent } from './helpers/receiptSeed';
import { startGateway } from './helpers/gatewayProcess';
import { join } from 'node:path';
import { loadConfig, type GatewayConfig } from '../src/config';

const DB_URL = testDatabaseUrl();
const APP_PW = 'mig026-app-pw-not-a-secret';

let admin: Pool;
let app: Pool;
let config: GatewayConfig;

const RUN_COLS = `idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at`;

/** app: INSERT a run with `extra` columns; returns the promise (to assert on). */
function appInsert(over: Record<string, unknown> = {}): Promise<unknown> {
  const row: Record<string, unknown> = {
    idempotency_key: `m26-${randomUUID()}`, correlation_id: randomUUID(), tool_name: 'test_read', action_class: 'read',
    actor_id: 'm26-agent', payload_hash: 'a'.repeat(64), current_state: 'proposed', risk_tier: 1,
    ttl_expires_at: new Date(Date.now() + 300_000), ...over,
  };
  const cols = Object.keys(row);
  return app.query(`INSERT INTO action_runs (${cols.join(', ')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(', ')})`,
    cols.map(c => row[c]));
}

const seed = (state: Parameters<typeof seedRun>[2]['state'], extra: Partial<Parameters<typeof seedRun>[2]> = {}) =>
  seedRun(admin, config, { state, toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: 'm26-agent', ...extra });

async function row(id: string): Promise<Record<string, unknown>> {
  const { rows } = await admin.query('SELECT * FROM action_runs WHERE id = $1', [id]);
  return rows[0] as Record<string, unknown>;
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = 'm26-agent';
  process.env.AGENT_TOKEN = 'm26-agent-token-that-is-32-chars!!';
  process.env.APPROVER_ID = 'm26-approver';
  process.env.APPROVER_TOKEN = 'm26-approver-token-that-32-chars!';
  process.env.AUDIT_HMAC_KEYS = 'k1:m26-test-audit-key-that-32-chars!!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'d'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'm26-redaction-key-that-is-32-ch!!';
  config = loadConfig();
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
});

afterAll(async () => {
  await app.end();
  await admin.end();
});

describe('INSERT: only fresh proposals, never a used id or correlation_id', () => {
  it('a fresh proposal is accepted', async () => {
    await expect(appInsert()).resolves.toBeDefined();
  });

  it.each([
    ['a decided state', { current_state: 'approved' }],
    ['an executing state', { current_state: 'executing' }],
    ['approved_by', { approved_by: 'someone' }],
    ['retention_delete_at', { retention_delete_at: new Date(Date.now() + 1000) }],
    ['terminal_at', { terminal_at: new Date() }],
    ['execution_claimed_at', { execution_claimed_at: new Date() }],
    ['a stored result', { result_expires_at: new Date(Date.now() + 3600_000) }],
    ['failure columns', { failure_message: 'x' }],
  ])('refused: a new run with %s', async (_n, over) => {
    await expect(appInsert(over)).rejects.toThrow(/fresh proposal/);
  });

  it('refused: re-creating a deleted run with its id (a new correlation_id)', async () => {
    const run = await seed('rejected');
    await adminSeed(admin, 'DELETE FROM approval_receipts WHERE correlation_id = $1', [run.correlationId]);
    await adminSeed(admin, 'DELETE FROM action_runs WHERE id = $1', [run.id]);
    await expect(appInsert({ id: run.id })).rejects.toThrow(/already has audit events; a deleted run cannot be re-created/);
  });

  it('refused: a new run with a deleted run\'s correlation_id', async () => {
    const run = await seed('rejected');
    await adminSeed(admin, 'DELETE FROM approval_receipts WHERE correlation_id = $1', [run.correlationId]);
    await adminSeed(admin, 'DELETE FROM action_runs WHERE id = $1', [run.id]);
    await expect(appInsert({ correlation_id: run.correlationId })).rejects.toThrow(/correlation_id was already used/);
  });
});

describe('UPDATE: retention, terminal_at and set-once columns', () => {
  it('terminal_at is set by the database on a terminal transition; a value the role supplies is ignored', async () => {
    const run = await seed('pending_approval');
    const longAgo = new Date(Date.now() - 400 * 86_400_000);
    await app.query(`UPDATE action_runs SET current_state = 'expired', terminal_at = $2 WHERE id = $1`, [run.id, longAgo]);
    const r = await row(run.id);
    expect(Math.abs((r['terminal_at'] as Date).getTime() - Date.now())).toBeLessThan(60_000);
  });

  it('refused: setting or changing terminal_at outside a terminal transition', async () => {
    const pending = await seed('pending_approval');
    await expect(app.query('UPDATE action_runs SET terminal_at = clock_timestamp() WHERE id = $1', [pending.id]))
      .rejects.toThrow(/terminal_at is set by the database/);
    const done = await seed('rejected');
    await expect(app.query(`UPDATE action_runs SET terminal_at = terminal_at - interval '400 days' WHERE id = $1`, [done.id]))
      .rejects.toThrow(/terminal_at is set by the database/);
  });

  it('refused: a retention date before the floor in a terminal transition (hole 2: now + 1 second)', async () => {
    const run = await seed('pending_approval');
    await expect(app.query(
      `UPDATE action_runs SET current_state = 'rejected', retention_delete_at = clock_timestamp() + interval '1 second' WHERE id = $1`, [run.id],
    )).rejects.toThrow(/before the minimum retention of 30 days/);
  });

  it('a retention date at the floor is accepted; it is then immutable', async () => {
    const run = await seed('pending_approval');
    await app.query(
      `UPDATE action_runs SET current_state = 'rejected', retention_delete_at = clock_timestamp() + interval '30 days' WHERE id = $1`, [run.id]);
    await expect(app.query(`UPDATE action_runs SET retention_delete_at = retention_delete_at + interval '1 day' WHERE id = $1`, [run.id]))
      .rejects.toThrow(/retention_delete_at is immutable once set/);
  });

  it('refused: a retention date outside a terminal transition', async () => {
    const run = await seed('pending_approval');
    await expect(app.query(`UPDATE action_runs SET retention_delete_at = clock_timestamp() + interval '60 days' WHERE id = $1`, [run.id]))
      .rejects.toThrow(/only be set in a terminal state transition/);
  });

  it('refused: changing a run\'s id', async () => {
    const run = await seed('pending_approval');
    await expect(app.query('UPDATE action_runs SET id = $2 WHERE id = $1', [run.id, randomUUID()]))
      .rejects.toThrow(/immutable column/);
  });

  it('execution_claimed_at: not on an approved run, set once while executing, never reset', async () => {
    const approved = await seed('approved');
    await expect(app.query('UPDATE action_runs SET execution_claimed_at = clock_timestamp() WHERE id = $1', [approved.id]))
      .rejects.toThrow(/execution_claimed_at can be set once, while executing/);
    const executing = await seed('executing');
    await app.query('UPDATE action_runs SET execution_claimed_at = clock_timestamp() WHERE id = $1', [executing.id]);
    await expect(app.query('UPDATE action_runs SET execution_claimed_at = NULL WHERE id = $1', [executing.id]))
      .rejects.toThrow(/execution_claimed_at can be set once/);
    await expect(app.query(`UPDATE action_runs SET execution_claimed_at = clock_timestamp() + interval '1 hour' WHERE id = $1`, [executing.id]))
      .rejects.toThrow(/execution_claimed_at can be set once/);
  });

  it('result_expires_at: set once', async () => {
    const run = await seed('executed');
    await app.query(`UPDATE action_runs SET result_expires_at = clock_timestamp() + interval '1 hour' WHERE id = $1`, [run.id]);
    await expect(app.query(`UPDATE action_runs SET result_expires_at = clock_timestamp() + interval '1 year' WHERE id = $1`, [run.id]))
      .rejects.toThrow(/result_expires_at is immutable once set/);
  });
});

describe('DELETE: never before terminal_at + the floor', () => {
  it('refused: a genuine terminal run inside its retention', async () => {
    const run = await seed('rejected');
    await expect(app.query('DELETE FROM action_runs WHERE id = $1', [run.id])).rejects.toThrow(/illegal delete/);
  });

  it('refused: retention_delete_at in the past but terminal_at recent (the floor counts from terminal_at)', async () => {
    const run = await seed('rejected');
    await adminSeed(admin, `UPDATE action_runs SET retention_delete_at = clock_timestamp() - interval '1 second' WHERE id = $1`, [run.id]);
    await expect(app.query('DELETE FROM action_runs WHERE id = $1', [run.id])).rejects.toThrow(/minimum retention 30 days/);
  });

  it('allowed: past both the retention date and the floor', async () => {
    const run = await seed('rejected');
    await adminSeed(admin, `UPDATE action_runs SET retention_delete_at = clock_timestamp() - interval '1 second',
      terminal_at = clock_timestamp() - interval '31 days' WHERE id = $1`, [run.id]);
    const r = await app.query('DELETE FROM action_runs WHERE id = $1', [run.id]);
    expect(r.rowCount).toBe(1);
  });

  it('refused: any delete when the retention policy row is missing', async () => {
    const run = await seed('rejected');
    await adminSeed(admin, `UPDATE action_runs SET retention_delete_at = clock_timestamp() - interval '1 second',
      terminal_at = clock_timestamp() - interval '31 days' WHERE id = $1`, [run.id]);
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await c.query('DELETE FROM retention_policy');
      await c.query("SET LOCAL ROLE agentgate_app");
      await expect(c.query('DELETE FROM action_runs WHERE id = $1', [run.id])).rejects.toThrow(/retention_policy is missing/);
    } finally {
      await c.query('ROLLBACK');
      c.release();
    }
  });
});

describe('read-only tables', () => {
  it.each([
    ['UPDATE retention_policy SET min_days = 1'],
    ['DELETE FROM retention_policy'],
    ['INSERT INTO retention_policy (id, min_days) VALUES (2, 1)'],
    ['UPDATE audit_binding_cutoff SET seq_no = 0'],
    ['DELETE FROM audit_binding_cutoff'],
  ])('refused for the app role: %s', async sql => {
    await expect(app.query(sql)).rejects.toThrow(/permission denied/);
  });

  it('the app role can read both', async () => {
    const { rows } = await app.query('SELECT (SELECT min_days FROM retention_policy WHERE id = 1) AS d, (SELECT seq_no FROM audit_binding_cutoff WHERE id = 1) AS s');
    expect(rows[0]).toEqual({ d: 30, s: '0' });
  });
});

describe('audit_events', () => {
  it('one execution_claimed event per run (unique index)', async () => {
    const run = await seed('executing');
    const ev = { runId: run.id, type: 'execution_claimed', actor: 'm26-agent', tool: 'test_read', payloadHash: run.hash,
      metadata: { correlation_id: run.correlationId }, createdAt: new Date() };
    await insertRawEvent(app, ev);
    await expect(insertRawEvent(app, ev)).rejects.toMatchObject({ code: '23505' });
  });

  it('refused: a run event without a string correlation_id', async () => {
    const run = await seed('proposed');
    for (const metadata of [{}, { correlation_id: 42 }, { correlation_id: null }]) {
      await expect(insertRawEvent(app, { runId: run.id, type: 'detail_viewed', actor: 'x', tool: 'test_read', payloadHash: run.hash, metadata }))
        .rejects.toMatchObject({ code: '23514' });
    }
  });

  it('circuit_tripped is a run-less event', async () => {
    await expect(insertRawEvent(app, { runId: null, type: 'circuit_tripped', actor: 'system', tool: 'test_read', payloadHash: '0'.repeat(64), metadata: {} }))
      .resolves.toEqual(expect.any(Number));
  });
});

describe('approval_receipts', () => {
  async function decisionOf(runId: string): Promise<{ seq: number; hash: string }> {
    const { rows } = await admin.query<{ seq_no: string; event_hash: string }>(
      `SELECT seq_no, event_hash FROM audit_events WHERE action_run_id = $1 AND event_type = 'approved'`, [runId]);
    return { seq: Number(rows[0]!.seq_no), hash: rows[0]!.event_hash };
  }
  const insertReceipt = (pool: Pool, correlationId: string, seq: number, hash: string) => {
    const json = { correlation_id: correlationId, decision: 'approved', key_id: 'r1', audit_seq_no: seq, audit_event_hash: hash };
    return pool.query(
      `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id) VALUES ($1, 'approved', $2::jsonb, 'sig', 'r1')`,
      [correlationId, JSON.stringify(json)]);
  };

  it('refused: a receipt naming an event that does not exist', async () => {
    const run = await seed('approved');
    await expect(insertReceipt(app, run.correlationId, 999_999, 'f'.repeat(64))).rejects.toThrow(/is not this decision/);
  });

  it('refused: a receipt naming another run\'s decision event', async () => {
    const a = await seed('approved');
    const b = await seed('approved');
    const d = await decisionOf(a.id);
    await expect(insertReceipt(app, b.correlationId, d.seq, d.hash)).rejects.toThrow(/for another correlation_id/);
  });

  it('refused: a receipt whose row and receipt_json disagree', async () => {
    const run = await seed('approved');
    const d = await decisionOf(run.id);
    const json = { correlation_id: run.correlationId, decision: 'approved', key_id: 'r1', audit_seq_no: d.seq, audit_event_hash: d.hash };
    await expect(app.query(
      `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id) VALUES ($1, 'approved', $2::jsonb, 'sig', 'r2')`,
      [run.correlationId, JSON.stringify(json)])).rejects.toThrow(/row and its receipt_json disagree/);
  });

  // Migration 026 made this one receipt per decision (unique index). Migration 027
  // drops that on purpose: the login could fill the one slot with junk before the
  // genuine receipt was written. Now any number of rows may name a decision and
  // the one whose signature verifies counts; each row is still tied to the
  // decision event by the insert trigger (tests above and test/migration027).
  it('since migration 027: a second row for one decision is accepted, and still only for that decision', async () => {
    const a = await seed('approved');
    const b = await seed('approved');
    const d = await decisionOf(a.id);
    await insertReceipt(app, a.correlationId, d.seq, d.hash);
    await insertReceipt(app, a.correlationId, d.seq, d.hash);
    const { rows } = await admin.query<{ n: string }>('SELECT count(*) AS n FROM approval_receipts WHERE decision_seq_no = $1', [d.seq]);
    expect(Number(rows[0]!.n)).toBe(2);
    await expect(insertReceipt(app, b.correlationId, d.seq, d.hash)).rejects.toThrow(/for another correlation_id/);
  });
});

describe('no objects for the gateway\'s roles', () => {
  it('refused: a TEMP table that would shadow audit_events', async () => {
    await expect(app.query('CREATE TEMP TABLE audit_events (x int)')).rejects.toThrow(/permission denied/);
  });

  it('refused: a table or function in public', async () => {
    await expect(app.query('CREATE TABLE public.m26_x (x int)')).rejects.toThrow(/permission denied/);
    await expect(app.query('CREATE FUNCTION public.m26_f() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$')).rejects.toThrow(/permission denied/);
  });

  it('every plpgsql function in public pins search_path', async () => {
    const { rows } = await admin.query<{ proname: string; cfg: string[] | null }>(
      `SELECT p.proname, p.proconfig AS cfg FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang
        WHERE n.nspname = 'public' AND l.lanname = 'plpgsql'`);
    expect(rows.length).toBeGreaterThan(0);
    const unpinned = rows.filter(r => !(r.cfg ?? []).some(c => c.startsWith('search_path=pg_catalog')));
    expect(unpinned.map(r => r.proname)).toEqual([]);
  });
});

/** The built gateway's environment (env identity mode, executor off), as agentgate_app. */
function gatewayEnv(over: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: join(__dirname, '..', 'config', 'tools.json'),
    AGENT_ID: 'm26-agent', AGENT_TOKEN: 'm26-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'm26-approver', APPROVER_TOKEN: 'm26-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: 'k1:m26-test-audit-key-that-32-chars!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'d'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'm26-redaction-key-that-is-32-ch!!',
    EXECUTOR_ENABLED: 'false', ...over,
  };
}

describe('startup', () => {
  it('starts with RETENTION_DAYS at the floor', async () => {
    const gw = await startGateway('m26-ok', gatewayEnv({ RETENTION_DAYS: '30' }));
    await gw.stop();
  });

  it('refuses to start with RETENTION_DAYS below the floor', async () => {
    await expect(startGateway('m26-low', gatewayEnv({ RETENTION_DAYS: '7' })))
      .rejects.toThrow(/exited during start \(1\).*RETENTION_DAYS is below the minimum retention/);
  });
});

// Last: rebuilds the schema at 025.
describe('upgrading from 025', () => {
  async function legacyRun(state: string, updatedDaysAgo: number): Promise<{ id: string; correlation_id: string }> {
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL session_replication_role = replica');
      const { rows } = await c.query<{ id: string; correlation_id: string }>(
        `INSERT INTO action_runs (${RUN_COLS}, updated_at)
         VALUES ($1, $2, 'test_read', 'read', 'legacy-agent', repeat('a', 64), $3, 1, clock_timestamp(), clock_timestamp() - make_interval(days => $4))
         RETURNING id, correlation_id`, [`legacy-${randomUUID()}`, randomUUID(), state, updatedDaysAgo]);
      await c.query('COMMIT');
      return rows[0]!;
    } catch (err) {
      await c.query('ROLLBACK');
      throw err;
    } finally {
      c.release();
    }
  }

  async function legacyReceipt(correlationId: string, seq: number): Promise<void> {
    await adminSeed(admin,
      `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id) VALUES ($1, 'approved', $2::jsonb, 'sig', 'r1')`,
      [correlationId, JSON.stringify({ correlation_id: correlationId, decision: 'approved', key_id: 'r1', audit_seq_no: seq })]);
  }

  it('aborts on two receipts for one decision; after they are resolved: cutoff = chain head, terminal_at backfilled', async () => {
    await resetAndMigrate(admin, { upTo: '025' });
    const a = await legacyRun('executed', 40);
    const b = await legacyRun('rejected', 2);
    const live = await legacyRun('pending_approval', 1);
    const seq = await insertRawEvent(admin, { runId: a.id, type: 'approved', actor: 'legacy-approver', tool: 'test_read',
      payloadHash: 'a'.repeat(64), metadata: { from: 'pending_approval', to: 'approved' } });
    await legacyReceipt(a.correlation_id, seq);
    await legacyReceipt(b.correlation_id, seq);

    // A gateway with this change refuses to start on the old schema.
    await expect(startGateway('m26-old', gatewayEnv())).rejects.toThrow(/exited during start \(1\).*migration 026/);

    await expect(applyMigration(admin, '026')).rejects.toThrow(/2 receipts name audit event #\d+; at most one receipt per decision/);
    // The failed migration left nothing behind (one transaction).
    const { rows: none } = await admin.query(`SELECT to_regclass('public.retention_policy') AS t`);
    expect(none[0]).toEqual({ t: null });

    await adminSeed(admin, 'DELETE FROM approval_receipts WHERE correlation_id = $1', [b.correlation_id]);
    await applyMigration(admin, '026');

    const { rows: cut } = await admin.query<{ seq_no: string }>('SELECT seq_no FROM audit_binding_cutoff WHERE id = 1');
    expect(Number(cut[0]!.seq_no)).toBe(seq);
    const { rows } = await admin.query<{ id: string; ok: boolean | null }>(
      `SELECT id, terminal_at = updated_at AS ok FROM action_runs WHERE id = ANY($1)`, [[a.id, b.id, live.id]]);
    const byId = Object.fromEntries(rows.map(r => [r.id, r.ok]));
    expect(byId).toEqual({ [a.id]: true, [b.id]: true, [live.id]: null });

    // The legacy run 40 days past its terminal transition can now be purged; the 2-day one can't.
    await adminSeed(admin, `UPDATE action_runs SET retention_delete_at = clock_timestamp() - interval '1 second' WHERE id = ANY($1)`, [[a.id, b.id]]);
    await adminSeed(admin, 'DELETE FROM approval_receipts WHERE correlation_id = $1', [a.correlation_id]);
    await expect(app.query('DELETE FROM action_runs WHERE id = $1', [b.id])).rejects.toThrow(/illegal delete/);
    expect((await app.query('DELETE FROM action_runs WHERE id = $1', [a.id])).rowCount).toBe(1);
  });

  // Before 026 the app role could store a row past the head, or move the head. Either leaves
  // the head not naming the last event; 026 aborts until the owner points it at the last event.
  it.each([
    ['a row stored at head + 1 without moving the head', `
      INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
        payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
      SELECT h.seq_no + 1, NULL, 'identity_created', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb,
             h.event_hash, repeat('f', 64), 'k1', clock_timestamp(), 1 FROM audit_chain_head h WHERE h.id = 1`],
    ['the head rewound (seq_no = 1)', `UPDATE audit_chain_head SET seq_no = 1 WHERE id = 1`],
    ['the head moved forward (seq_no + 5)', `UPDATE audit_chain_head SET seq_no = seq_no + 5 WHERE id = 1`],
    ['the head hash rewritten', `UPDATE audit_chain_head SET event_hash = repeat('e', 64) WHERE id = 1`],
  ])('aborts when the chain head does not name the last event (%s); applies after the documented repair', async (_n, damage) => {
    await resetAndMigrate(admin, { upTo: '025' });
    const run = await legacyRun('executed', 40);
    for (let i = 0; i < 3; i++) {
      await insertRawEvent(admin, { runId: run.id, type: 'executed', actor: 'legacy', tool: 'test_read', payloadHash: 'a'.repeat(64), metadata: {} });
    }
    await app.query(damage);
    await expect(applyMigration(admin, '026')).rejects.toThrow(/audit_chain_head \(seq_no \d+\) does not name the last audit event/);
    // The repair (docs/operations.md, "Upgrading to migration 026"): point the head at the last stored event.
    await admin.query(`UPDATE audit_chain_head h SET seq_no = e.seq_no, event_hash = e.event_hash
                         FROM (SELECT seq_no, event_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1) e WHERE h.id = 1`);
    await applyMigration(admin, '026');
    const { rows } = await admin.query<{ ok: boolean }>(`SELECT (SELECT seq_no FROM audit_chain_head) = (SELECT max(seq_no) FROM audit_events) AS ok`);
    expect(rows[0]!.ok).toBe(true);
    // and the next append lands at head + 1
    await insertRawEvent(app, { runId: null, type: 'circuit_tripped', actor: 'x', tool: 'x', payloadHash: '0'.repeat(64), metadata: {} });
  });
});
