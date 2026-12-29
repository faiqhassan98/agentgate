/**
 * Append discipline: the database, not the gateway, keeps audit_events and
 * audit_chain_head in step.
 *
 * Threat model: the agentgate_app login, no keys. Every attack runs as that
 * role (the `attacker` pool). The gateway's own writes go through a second
 * pool on the same login (`gw`), exactly as the server writes them.
 *
 * Before: one INSERT at head + 1 that didn't move the head (or one at head + 5,
 * or UPDATE audit_chain_head SET seq_no = 1) made every later append fail with
 * a duplicate key on audit_events_pkey. The app role can't delete audit rows, so
 * the gateway stayed halted after the password was rotated and the attacker's
 * sessions were ended.
 *
 * Now: an insert is accepted only at head + 1 with prev_event_hash equal to the
 * head hash, and the database advances the head in the same statement. The app
 * role can lock the head (audit_lock_head()) but can't move, rewind or rewrite
 * it. A junk row appended that way is harmless: it is never verified, readers
 * alert on it, and genuine events after it still work.
 */
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { Pool, type PoolClient } from 'pg';

jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));

import { clearLogs, logs } from './helpers/logCapture';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { tx } from './helpers/receiptSeed';
import { loadConfig, type GatewayConfig } from '../src/config';
import type { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { claimAndRun, type ExecutorConfig } from '../src/executor/worker';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { resetProofAlerts_TEST_ONLY } from '../src/audit/proof';
import { batchFlush } from '../src/audit/writer';
import type { AuditEventInput, ChainedEvent } from '../src/audit/chain';
import { runVerify } from '../src/cli/verify-chain';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const AGENT = 'append-agent';
const APPROVER = 'append-approver';

let admin: Pool;
let attacker: Pool;
let gw: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;
let appPw = '';

const appUrl = (pw: string) => {
  const u = new URL(DB_URL);
  return `postgres://agentgate_app:${pw}@${u.host}${u.pathname}`;
};
const ownerUrl = () => {
  const u = new URL(DB_URL);
  return `postgres://postgres:postgres@${u.host}${u.pathname}`;
};

/** A throwaway password for the app login (never a real one). */
async function setAppPassword(): Promise<void> {
  appPw = `append-app-pw-${randomUUID()}`;
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${appPw}'`);
}

/**
 * The incident response: rotate the app password and end every app session,
 * the attacker's included. The gateway reconnects with the new password.
 */
async function rotateAndCutOff(): Promise<void> {
  await setAppPassword();
  await admin.query(
    `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'agentgate_app' AND pid <> pg_backend_pid()`);
  await attacker.end().catch(() => undefined);
  await gw.end().catch(() => undefined);
  openPools();
}

function openPools(): void {
  attacker = new Pool({ connectionString: appUrl(appPw), max: 4 });
  gw = new Pool({ connectionString: appUrl(appPw), max: 8 });
  // A terminated idle session is reported on the pool; it is expected here.
  attacker.on('error', () => undefined);
  gw.on('error', () => undefined);
}

async function attempt(sql: string, params: unknown[] = []): Promise<string | null> {
  try { await attacker.query(sql, params); return null; } catch (e) { return (e as Error).message; }
}

async function head(): Promise<{ seq: number; hash: string }> {
  const { rows } = await admin.query<{ seq_no: string; event_hash: string }>(
    'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1');
  return { seq: Number(rows[0]!.seq_no), hash: rows[0]!.event_hash };
}

async function lastEvent(): Promise<{ seq: number; hash: string } | null> {
  const { rows } = await admin.query<{ seq_no: string; event_hash: string }>(
    'SELECT seq_no, event_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1');
  return rows[0] ? { seq: Number(rows[0].seq_no), hash: rows[0].event_hash } : null;
}

const input = (n: number): AuditEventInput => ({
  actionRunId: null, eventType: 'circuit_tripped', actorId: 'gateway', toolName: `append-tool-${n}`,
  payloadHash: '0'.repeat(64), metadata: { n },
});

/** A genuine append, through the gateway's writer, on the gateway's login. */
async function genuine(count = 1): Promise<ChainedEvent[]> {
  return tx(gw, c => batchFlush(c, Array.from({ length: count }, (_, i) => input(i)), config.auditHmacKeys));
}

/** SQL for one junk row (app role): seq_no and prev_event_hash as SQL expressions over h (the head). */
const junkRow = (seqExpr: string, prevExpr: string, hash = 'f'.repeat(64)) => `
  INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
    payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
  SELECT ${seqExpr}, NULL, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb,
         ${prevExpr}, '${hash}', 'k1', clock_timestamp(), 1
    FROM audit_chain_head h WHERE h.id = 1`;

async function verify(): Promise<{ exitCode: number; output: string }> {
  return runVerify({ databaseUrl: ownerUrl(), keyRing: config.auditHmacKeys, batch: 500, headFile: null });
}

/** The chain is contiguous from 1 to the head, and the head names the last row. */
async function expectContiguous(): Promise<void> {
  const { rows } = await admin.query<{ n: string; max: string | null }>(
    'SELECT count(*) AS n, max(seq_no) AS max FROM audit_events');
  const h = await head();
  expect(Number(rows[0]!.n)).toBe(h.seq);
  expect(Number(rows[0]!.max ?? 0)).toBe(h.seq);
  const last = await lastEvent();
  if (last) expect(last.hash).toBe(h.hash);
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = AGENT;
  process.env.AGENT_TOKEN = 'append-agent-token-that-is-32-chars';
  process.env.APPROVER_ID = APPROVER;
  process.env.APPROVER_TOKEN = 'append-approver-token-that-32-char!';
  process.env.AUDIT_HMAC_KEYS = 'k1:append-test-audit-key-that-32-chars';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'7'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'append-redaction-key-that-32-chars!';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  config = loadConfig();
  admin = new Pool({ connectionString: DB_URL, max: 10 });
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
});

beforeEach(async () => {
  await resetAndMigrate(admin);
  await setAppPassword();
  openPools();
  resetProofAlerts_TEST_ONLY();
  clearLogs();
  await genuine(2); // a short genuine chain to attack
});

afterEach(async () => {
  await attacker.end().catch(() => undefined);
  await gw.end().catch(() => undefined);
});

afterAll(async () => {
  await admin.end();
});

// ─────────────────────────────────────────────────────────────────────────────
describe('the attacks that halted every later append', () => {
  it('INSERT at head + 1 without moving the head: the database moves it; genuine appends continue after rotation', async () => {
    const before = await head();
    // The attacker never touches the head; whatever the database does with the row, nothing may be left behind
    // that stops a genuine append.
    await attempt(junkRow('h.seq_no + 1', 'h.event_hash'));
    await rotateAndCutOff();
    const after = await genuine();
    expect(after[0]!.seqNo).toBe(before.seq + 2);
    await expectContiguous();
  });

  it('INSERT at head + 5: refused; the next genuine append is head + 1', async () => {
    const before = await head();
    expect(await attempt(junkRow('h.seq_no + 5', 'h.event_hash'))).toMatch(/audit_events: append/);
    await rotateAndCutOff();
    const after = await genuine(6);
    expect(after.map(e => e.seqNo)).toEqual([1, 2, 3, 4, 5, 6].map(i => before.seq + i));
    await expectContiguous();
    expect((await verify()).exitCode).toBe(0);
  });

  it('INSERT at head + 1 with a prev_event_hash that is not the head hash: refused', async () => {
    expect(await attempt(junkRow('h.seq_no + 1', `repeat('a', 64)`))).toMatch(/audit_events: append/);
    expect(await attempt(junkRow('h.seq_no', 'h.event_hash'))).not.toBeNull();       // the head's own seq_no
    expect(await attempt(junkRow('h.seq_no - 1', 'h.event_hash'))).not.toBeNull();
    await rotateAndCutOff();
    await genuine();
    await expectContiguous();
    expect((await verify()).exitCode).toBe(0);
  });

  it.each([
    ['rewind: SET seq_no = 1', `UPDATE audit_chain_head SET seq_no = 1 WHERE id = 1`],
    ['forward: SET seq_no = seq_no + 5', `UPDATE audit_chain_head SET seq_no = seq_no + 5 WHERE id = 1`],
    ['rewrite: SET event_hash', `UPDATE audit_chain_head SET event_hash = repeat('e', 64) WHERE id = 1`],
    ['delete the head', `DELETE FROM audit_chain_head`],
    ['insert another head', `INSERT INTO audit_chain_head (id, seq_no, event_hash) VALUES (2, 0, repeat('0', 64))`],
    ['lock it with FOR UPDATE directly', `SELECT 1 FROM audit_chain_head WHERE id = 1 FOR UPDATE`],
    ['truncate', `TRUNCATE audit_chain_head`],
  ])('the app role can\'t touch the head: %s', async (_n, sql) => {
    const before = await head();
    expect(await attempt(sql)).toMatch(/permission denied/);
    expect(await head()).toEqual(before);
    await rotateAndCutOff();
    await genuine();
    await expectContiguous();
    expect((await verify()).exitCode).toBe(0);
  });

  it('none of it can be done in one statement either (a writable CTE that inserts and moves the head)', async () => {
    const err = await attempt(`
      WITH ins AS (${junkRow('h.seq_no + 1', 'h.event_hash')} RETURNING seq_no)
      UPDATE audit_chain_head SET seq_no = 1 WHERE id = 1`);
    expect(err).toMatch(/permission denied/);
    await rotateAndCutOff();
    await genuine();
    await expectContiguous();
  });

  it('INSERT ... ON CONFLICT DO NOTHING that the conflict skips: the head does not move to a row that was never stored', async () => {
    // A run and its genuine claim, then a junk claim for the same run at head + 1: the unique
    // claim index skips the junk row. The head must still name the last stored row.
    const run = await seedRun(gw, config, { state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER });
    await tx(gw, c => batchFlush(c, [{
      actionRunId: run.id, correlationId: run.correlationId, eventType: 'execution_claimed', actorId: 'gateway',
      toolName: 'test_read', payloadHash: run.hash, metadata: {},
    }], config.auditHmacKeys));
    const before = await head();
    await attempt(`
      INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
        payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
      SELECT h.seq_no + 1, $1, 'execution_claimed', 'junk', 'junk', repeat('0', 64), NULL,
             jsonb_build_object('correlation_id', $2::text), h.event_hash, repeat('f', 64), 'k1', clock_timestamp(), 1
        FROM audit_chain_head h WHERE h.id = 1
      ON CONFLICT DO NOTHING`, [run.id, run.correlationId]);
    expect(await head()).toEqual(before);
    await genuine();
    await expectContiguous();
    expect((await verify()).exitCode).toBe(0);
  });

  it('a junk row in a transaction that rolls back leaves the head where it was', async () => {
    const before = await head();
    const c: PoolClient = await attacker.connect();
    try {
      await c.query('BEGIN');
      await c.query(junkRow('h.seq_no + 1', 'h.event_hash')).catch(() => undefined);
      await c.query('ROLLBACK');
    } finally { c.release(); }
    expect(await head()).toEqual(before);
    await genuine();
    await expectContiguous();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('a junk row appended at head + 1 with the head hash is harmless', () => {
  it('accepted; the head names it; it is never verified; the next genuine event chains onto it and verifies', async () => {
    const before = await head();
    expect(await attempt(junkRow('h.seq_no + 1', 'h.event_hash'))).toBeNull();
    expect(await head()).toEqual({ seq: before.seq + 1, hash: 'f'.repeat(64) });
    await rotateAndCutOff();
    const [ev] = await genuine();
    expect(ev!.seqNo).toBe(before.seq + 2);
    expect(ev!.prevEventHash).toBe('f'.repeat(64));
    await expectContiguous();
    // verify-chain reports the junk row (and only it).
    const v = await verify();
    expect(v.exitCode).toBe(1);
    expect(v.output).toContain(`"brokenAtSeq":${before.seq + 1}`);
    // The writer did not take the junk row's time, and said so.
    expect(logs().some(l => l['step'] === 'audit_head_time_unverified' && l['seqNo'] === before.seq + 1)).toBe(true);
  });

  it('junk right before and right after a genuine approval: the run is executed once; an alert names the junk', async () => {
    expect(await attempt(junkRow('h.seq_no + 1', 'h.event_hash'))).toBeNull();
    const run = await seedRun(gw, config, { state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER, payload: { q: 'junk-neighbours' } });
    expect(await attempt(junkRow('h.seq_no + 1', 'h.event_hash', 'e'.repeat(64)))).toBeNull();
    await rotateAndCutOff();
    const calls: unknown[] = [];
    const connector: GitHubConnector = { call: async (_t, p): Promise<ConnectorResult> => { calls.push(p); return { ok: true, data: { ok: 1 } }; } };
    for (let i = 0; i < 3 && await claimAndRun(gw, execConfig(), catalog, connector); i++) { /* until empty */ }
    expect(calls).toHaveLength(1);
    const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [run.id]);
    expect(rows[0]!.current_state).toBe('executed');
    expect(logs().some(l => l['security'] === true && String(l['step']).startsWith('audit_'))).toBe(true);
    await expectContiguous();
  });
});

function execConfig(): ExecutorConfig {
  return {
    payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
    approverId: config.approverId, executionWindowSecs: config.executionWindowSecs,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
describe('genuine writers keep working', () => {
  it('a multi-row batch is one INSERT; the head ends at its last row', async () => {
    const before = await head();
    const evs = await genuine(25);
    expect(evs.map(e => e.seqNo)).toEqual(Array.from({ length: 25 }, (_, i) => before.seq + 1 + i));
    expect(await head()).toEqual({ seq: evs[24]!.seqNo, hash: evs[24]!.eventHash });
    await expectContiguous();
    expect((await verify()).exitCode).toBe(0);
  });

  it('a raw multi-row INSERT is accepted only if each row chains onto the one before it', async () => {
    const before = await head();
    // row 2 names row 1 as its prev: accepted, head = row 2
    expect(await attempt(`
      INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
        payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
      SELECT h.seq_no + 1, NULL::uuid, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL::jsonb, '{}'::jsonb, h.event_hash, repeat('1', 64), 'k1', clock_timestamp(), 1
        FROM audit_chain_head h WHERE h.id = 1
      UNION ALL
      SELECT h.seq_no + 2, NULL, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb, repeat('1', 64), repeat('2', 64), 'k1', clock_timestamp(), 1
        FROM audit_chain_head h WHERE h.id = 1`)).toBeNull();
    expect(await head()).toEqual({ seq: before.seq + 2, hash: '2'.repeat(64) });
    // the second row does not chain: the whole statement is refused
    const mid = await head();
    expect(await attempt(`
      INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
        payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
      SELECT h.seq_no + 1, NULL::uuid, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL::jsonb, '{}'::jsonb, h.event_hash, repeat('3', 64), 'k1', clock_timestamp(), 1
        FROM audit_chain_head h WHERE h.id = 1
      UNION ALL
      SELECT h.seq_no + 2, NULL, 'circuit_tripped', 'junk', 'junk', repeat('0', 64), NULL, '{}'::jsonb, repeat('9', 64), repeat('4', 64), 'k1', clock_timestamp(), 1
        FROM audit_chain_head h WHERE h.id = 1`)).toMatch(/audit_events: append/);
    expect(await head()).toEqual(mid);
    await genuine();
    await expectContiguous();
  });

  it('40 concurrent writers (batches of 1 to 3) on the app login: every event stored once, contiguous, verifies', async () => {
    const before = await head();
    const sizes = Array.from({ length: 40 }, (_, i) => 1 + (i % 3));
    const results = await Promise.all(sizes.map(n => genuine(n)));
    const total = sizes.reduce((a, b) => a + b, 0);
    const seqs = results.flat().map(e => e.seqNo).sort((a, b) => a - b);
    expect(seqs).toEqual(Array.from({ length: total }, (_, i) => before.seq + 1 + i));
    await expectContiguous();
    expect((await verify()).exitCode).toBe(0);
  });

  it('concurrent genuine writers and an attacker inserting at head + 1 in a loop: nothing is lost, writes never stop', async () => {
    const before = await head();
    let stop = false;
    const noise = (async () => {
      for (let i = 0; !stop && i < 10_000; i++) {
        await attempt(junkRow('h.seq_no + 1', 'h.event_hash'));
        await new Promise(r => setImmediate(r));
      }
    })();
    let results: ChainedEvent[][];
    try {
      results = await Promise.all(Array.from({ length: 20 }, () => genuine(2)));
    } finally {
      stop = true;
      await noise;
    }
    // every genuine event is stored, at the seq_no the writer gave it
    for (const ev of results.flat()) {
      const { rows } = await admin.query<{ event_hash: string }>('SELECT event_hash FROM audit_events WHERE seq_no = $1', [ev.seqNo]);
      expect(rows[0]?.event_hash).toBe(ev.eventHash);
    }
    expect(results.flat()).toHaveLength(40);
    expect((await head()).seq).toBeGreaterThanOrEqual(before.seq + 40);
    await expectContiguous();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('the functions that act with elevated rights', () => {
  it('every SECURITY DEFINER function in public pins search_path and takes no arguments', async () => {
    const { rows } = await admin.query<{ f: string; nargs: number; cfg: string[] | null }>(`
      SELECT p.oid::regprocedure::text AS f, p.pronargs AS nargs, p.proconfig AS cfg
        FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.prosecdef`);
    expect(rows.map(r => r.f).sort()).toEqual(['audit_events_append()', 'audit_lock_head()']);
    for (const r of rows) {
      expect(r.nargs).toBe(0);
      expect(r.cfg).toEqual(['search_path=pg_catalog, public, pg_temp']);
    }
  });

  it('the app role can lock the head with audit_lock_head(), which returns it and changes nothing', async () => {
    const before = await head();
    const { rows } = await attacker.query<{ seq_no: string; event_hash: string }>('SELECT seq_no, event_hash FROM audit_lock_head()');
    expect({ seq: Number(rows[0]!.seq_no), hash: rows[0]!.event_hash }).toEqual(before);
    expect(await head()).toEqual(before);
  });

  it('the trigger function can\'t be called directly', async () => {
    expect(await attempt('SELECT audit_events_append()')).toMatch(/trigger functions can only be called as triggers|permission denied/);
  });

  it('only gateway_role (and the owner) may run audit_lock_head(): not PUBLIC, not the verifier role', async () => {
    const { rows } = await admin.query<{ pub: boolean; verifier: boolean; gw: boolean }>(`
      SELECT has_function_privilege('public', 'audit_lock_head()', 'EXECUTE') AS pub,
             has_function_privilege('agentgate_verifier', 'audit_lock_head()', 'EXECUTE') AS verifier,
             has_function_privilege('gateway_role', 'audit_lock_head()', 'EXECUTE') AS gw`);
    expect(rows[0]).toEqual({ pub: false, verifier: false, gw: true });
  });

  it('holding the head lock stalls writers only until the session is ended (document-only disruption)', async () => {
    const c = await attacker.connect();
    c.on('error', () => undefined); // it is terminated below
    await c.query('BEGIN');
    await c.query('SELECT * FROM audit_lock_head()');
    const { rows } = await c.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    let done = false;
    const w = genuine().then(r => { done = true; return r; });
    await new Promise(r => setTimeout(r, 500));
    expect(done).toBe(false);
    // detection: the lock holder is visible to the owner
    const { rows: holders } = await admin.query<{ pid: number }>(`
      SELECT l.pid FROM pg_locks l
       WHERE l.locktype = 'tuple' OR (l.relation = 'audit_chain_head'::regclass AND l.mode = 'RowShareLock' AND l.granted)`);
    expect(holders.map(h => h.pid)).toContain(rows[0]!.pid);
    await admin.query('SELECT pg_terminate_backend($1)', [rows[0]!.pid]);
    c.release(true);
    await w;
    expect(done).toBe(true);
    await expectContiguous();
  });
});
