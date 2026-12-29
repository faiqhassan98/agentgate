/**
 * Integration tests: the executor never loses an outcome and never calls the
 * connector without a breaker check, whatever the error.
 *
 *  - A breaker check that fails for a reason that is NOT "database
 *    unavailable" (a permission error, a bug) records the run as failed with
 *    NOT_EXECUTED; the connector is not called.
 *  - An outcome that can't be recorded for such a reason is kept on the queue,
 *    logged (rate-limited), and retried every poll, while other runs are still
 *    claimed and executed. Once the error goes away it is recorded.
 *
 * Errors are injected with a Proxy around the pool that fails one specific
 * query (named below) with a non-unavailable SQLSTATE; everything else is the
 * real database.
 */
import { Pool, type PoolClient } from 'pg';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { loadConfig, type GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { claimAndRun, OutcomeQueue } from '../src/executor/worker';
import { createExecutor } from '../src/executor';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { logger } from '../src/logger';

jest.setTimeout(30_000);

const DB_URL = testDatabaseUrl();
let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function execConfig() {
  return {
    payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours: config.resultRetentionHours,
  };
}

async function seedApprovedRun(): Promise<{ id: string }> {
  const tool = 'test_read';
  const payload = { q: randomUUID().slice(0, 8) };
  const idem = `retry-${randomUUID()}`;
  const { ciphertext, keyId } = encryptPayload(config.payloadKeys, JSON.stringify(payload), makeAad('retry-agent', idem, tool, null));
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, payload_encrypted,
        payload_key_id, current_state, risk_tier, catalog_version, approved_by, ttl_expires_at)
     VALUES ($1, $2, $3, 'read', 'retry-agent', $4, $5, $6, 'approved', 1, NULL, 'retry-approver',
             clock_timestamp() + interval '5 minutes')
     RETURNING id`,
    [idem, randomUUID(), tool, bindingHash(tool, null, payload), ciphertext, keyId],
  );
  return rows[0]!;
}

async function stateOf(id: string): Promise<string> {
  const { rows } = await pool.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [id]);
  return rows[0]!.current_state;
}

async function lastEvent(id: string): Promise<{ event_type: string; metadata: Record<string, unknown> }> {
  const { rows } = await pool.query<{ event_type: string; metadata: Record<string, unknown> }>(
    'SELECT event_type, metadata FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no DESC LIMIT 1', [id]);
  return rows[0]!;
}

function okConnector(): GitHubConnector & { call: jest.Mock } {
  return { call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: { done: true } })) };
}

/** A pool that fails one kind of query, chosen by `fail`, with `err`. Everything else reaches the database. */
function failingPool(fail: (sql: string, params: unknown[] | undefined) => boolean, err: () => unknown): Pool {
  const wrap = (q: (...a: unknown[]) => unknown) => function (this: unknown, sql: unknown, params?: unknown[]) {
    if (typeof sql === 'string' && fail(sql, params)) return Promise.reject(err());
    return q.call(this, sql, params);
  };
  return new Proxy(pool, {
    get(target, prop, recv) {
      if (prop === 'query') return wrap(target.query.bind(target) as (...a: unknown[]) => unknown);
      if (prop === 'connect') {
        return async () => {
          const c: PoolClient = await target.connect();
          // Own property for this checkout; withClient wraps it and removes it again on release.
          (c as unknown as { query: unknown }).query = wrap(Object.getPrototypeOf(c).query as (...a: unknown[]) => unknown);
          return c;
        };
      }
      return Reflect.get(target, prop, recv) as unknown;
    },
  });
}

const permissionDenied = () => Object.assign(new Error('permission denied for table'), { code: '42501' });

function steps(spy: jest.SpyInstance, step: string): Array<Record<string, unknown>> {
  return spy.mock.calls.map(c => c[0] as Record<string, unknown>).filter(o => o && o['step'] === step);
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = 'retry-agent';
  process.env.AGENT_TOKEN = 'retry-agent-token-that-is-32chars!';
  process.env.APPROVER_ID = 'retry-approver';
  process.env.APPROVER_TOKEN = 'retry-approver-tok-that-is-32chars';
  process.env.AUDIT_HMAC_KEYS = 'k1:retry-test-audit-key-32-chars-min!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'a'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'retry-redaction-key-that-32-chars!';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  config = loadConfig();
  pool = new Pool({ connectionString: DB_URL, max: 10 });
  await resetAndMigrate(pool);
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
});

afterAll(async () => { await pool.end(); });

beforeEach(async () => {
  // Nothing left over between tests: each starts with no approved/executing runs.
  await pool.query(`UPDATE action_runs SET current_state = 'failed' WHERE current_state IN ('approved', 'executing')`).catch(() => undefined);
});

describe('breaker check fails for a reason other than the database being unavailable', () => {
  const BREAKER_SQL = 'SELECT tripped FROM circuit_breaker';

  it.each([
    ['a permission error (42501)', permissionDenied],
    ['a non-database bug (TypeError)', () => new TypeError('cannot read properties of undefined')],
    ['a thrown non-Error value', () => 'weird'],
  ])('%s: recorded as failed / NOT_EXECUTED; the connector is not called', async (_name, err) => {
    const run = await seedApprovedRun();
    const conn = okConnector();
    const errorSpy = jest.spyOn(logger, 'error');
    try {
      const p = failingPool(sql => sql.includes(BREAKER_SQL), err);
      const queue = new OutcomeQueue();
      await expect(claimAndRun(p, execConfig(), catalog, conn, [], queue)).resolves.toBe(true);
      expect(queue.size).toBe(0);
      expect(steps(errorSpy, 'executor_breaker_check')).toEqual([expect.objectContaining({ runId: run.id })]);
    } finally {
      errorSpy.mockRestore();
    }
    expect(conn.call).not.toHaveBeenCalled();
    expect(await stateOf(run.id)).toBe('failed');
    expect(await lastEvent(run.id)).toMatchObject({ event_type: 'failed', metadata: { reason: ReasonCode.NOT_EXECUTED } });
  });

  it('an unavailable database during the check: also NOT_EXECUTED (queued), and the error is rethrown so the loop backs off', async () => {
    const run = await seedApprovedRun();
    const conn = okConnector();
    const down = Object.assign(new Error('connect EHOSTUNREACH'), { code: 'EHOSTUNREACH' });
    let calls = 0;
    // The check fails as unavailable; so does the first attempt to record (the database is "down").
    const p = failingPool((sql, params) => sql.includes(BREAKER_SQL)
      || (sql.includes('AND execution_claimed_at = $2::timestamptz') && params?.[0] === run.id && calls++ === 0), () => down);
    const queue = new OutcomeQueue();
    await expect(claimAndRun(p, execConfig(), catalog, conn, [], queue)).rejects.toBe(down);
    expect(queue.runIds()).toEqual([run.id]);
    expect(await queue.flush(pool, execConfig(), catalog)).toBe('available');
    expect(queue.size).toBe(0);
    expect(conn.call).not.toHaveBeenCalled();
    expect(await lastEvent(run.id)).toMatchObject({ event_type: 'failed', metadata: { reason: ReasonCode.NOT_EXECUTED } });
  });
});

describe('an outcome that cannot be recorded for an unrecognised reason', () => {
  const RECORD_SQL = 'AND execution_claimed_at = $2::timestamptz'; // recordOutcome's first query

  it('is kept and retried (never dropped); flush says the database is available', async () => {
    const run = await seedApprovedRun();
    const conn = okConnector();
    let poisoned = true;
    const p = failingPool((sql, params) => poisoned && sql.includes(RECORD_SQL) && params?.[0] === run.id, permissionDenied);
    const queue = new OutcomeQueue();
    const errorSpy = jest.spyOn(logger, 'error');
    try {
      await expect(claimAndRun(p, execConfig(), catalog, conn, [], queue)).resolves.toBe(true);
      expect(conn.call).toHaveBeenCalledTimes(1);
      expect(queue.runIds()).toEqual([run.id]);
      expect(steps(errorSpy, 'executor_record_outcome')).toEqual([expect.objectContaining({ runId: run.id, kind: 'result' })]);

      for (let i = 0; i < 3; i++) expect(await queue.flush(p, execConfig(), catalog)).toBe('available');
      expect(queue.runIds()).toEqual([run.id]);
      // Logged once, not once per attempt (rate-limited per run).
      expect(steps(errorSpy, 'executor_outcome_retry')).toEqual([expect.objectContaining({ runId: run.id, kind: 'result' })]);
      expect(await stateOf(run.id)).toBe('executing');

      poisoned = false;
      expect(await queue.flush(p, execConfig(), catalog)).toBe('available');
    } finally {
      errorSpy.mockRestore();
    }
    expect(queue.size).toBe(0);
    expect(await stateOf(run.id)).toBe('executed');
    expect(conn.call).toHaveBeenCalledTimes(1); // the queue holds results, not calls
  });

  it('one stuck outcome does not stop the others being recorded, nor new runs being claimed (executor loop)', async () => {
    const stuck = await seedApprovedRun();
    let poisoned = true;
    const p = failingPool((sql, params) => poisoned && sql.includes(RECORD_SQL) && params?.[0] === stuck.id, permissionDenied);
    const conn = okConnector();
    const ex = createExecutor(p, { ...execConfig(), executorPollMs: 50, executorBatchSize: 1 }, catalog, conn);
    const errorSpy = jest.spyOn(logger, 'error');
    try {
      ex.start();
      const waitUntil = async (what: string, ok: () => Promise<boolean>) => {
        for (let i = 0; i < 200; i++) { if (await ok()) return; await new Promise(r => setTimeout(r, 25)); }
        throw new Error(`timed out: ${what}`);
      };
      await waitUntil('stuck run called', async () => conn.call.mock.calls.length === 1);
      // New runs, approved after the stuck one: claimed and executed while it stays queued.
      const later = [await seedApprovedRun(), await seedApprovedRun()];
      for (const r of later) await waitUntil(`run ${r.id} executed`, async () => (await stateOf(r.id)) === 'executed');
      expect(await stateOf(stuck.id)).toBe('executing');
      expect(steps(errorSpy, 'executor_outcome_retry').length).toBe(1);

      poisoned = false;
      await waitUntil('stuck run recorded', async () => (await stateOf(stuck.id)) === 'executed');
    } finally {
      await ex.stop();
      errorSpy.mockRestore();
    }
    expect(conn.call).toHaveBeenCalledTimes(3);
  });
});
