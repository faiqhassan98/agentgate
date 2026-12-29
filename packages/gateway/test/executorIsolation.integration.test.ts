/**
 * The executor isolates each run: an unexpected error on one run is logged and
 * that run is failed closed (or, if even that fails, skipped for a while); it
 * never stops other runs from executing. The real executor loop
 * (createExecutor) runs against the real database; errors for one chosen run
 * are injected with a Proxy around the pool, as in executorOutcomeRetry.
 */
import { Pool, type PoolClient } from 'pg';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { waitFor } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';
import type { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { createExecutor, type Executor } from '../src/executor';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { ReasonCode } from '../src/errors/codes';
import { logger } from '../src/logger';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;
let executor: Executor | null = null;

function createConfig() {
  return {
    payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode, approverId: config.approverId,
    executionWindowSecs: config.executionWindowSecs, executorPollMs: 50, executorBatchSize: 5,
  };
}

const approved = (payload: Record<string, unknown>) => seedRun(pool, config, {
  state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: 'iso-agent', approvedBy: config.approverId, payload,
});

/** Records calls by payload tag; `throwFor` tags make call() throw instead of returning. */
function connector(throwFor: string[] = []): GitHubConnector & { tags: string[] } {
  const tags: string[] = [];
  return {
    tags,
    async call(_tool: string, payload: unknown): Promise<ConnectorResult> {
      const tag = String((payload as { tag?: string }).tag);
      tags.push(tag);
      if (throwFor.includes(tag)) throw new TypeError('connector bug');
      return { ok: true, data: { ok: 1 } };
    },
  };
}

/** A pool whose queries fail with `err()` when `fail(sql, params)` says so. */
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
          (c as unknown as { query: unknown }).query = wrap(Object.getPrototypeOf(c).query as (...a: unknown[]) => unknown);
          return c;
        };
      }
      return Reflect.get(target, prop, recv) as unknown;
    },
  });
}

const internal = () => Object.assign(new Error('internal error'), { code: 'XX000' });
const serialization = () => Object.assign(new Error('could not serialize access'), { code: '40001' });
const mentions = (params: unknown[] | undefined, id: string) => (params ?? []).some(p => p === id);

async function stateOf(id: string): Promise<{ state: string; reason: string | null; check: string | null }> {
  const { rows } = await pool.query<{ state: string; reason: string | null; check: string | null }>(
    `SELECT ar.current_state AS state,
            (SELECT metadata->>'reason' FROM audit_events WHERE action_run_id = ar.id AND metadata ? 'to' ORDER BY seq_no DESC LIMIT 1) AS reason,
            (SELECT metadata->>'check'  FROM audit_events WHERE action_run_id = ar.id AND metadata ? 'to' ORDER BY seq_no DESC LIMIT 1) AS check
       FROM action_runs ar WHERE ar.id = $1`, [id]);
  return rows[0]!;
}

function start(p: Pool, conn: GitHubConnector): void {
  executor = createExecutor(p, createConfig(), catalog, conn, { shutdownFlushMs: 200 });
  executor.start();
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = 'iso-agent';
  process.env.AGENT_TOKEN = 'iso-agent-token-that-is-32-chars!!';
  process.env.APPROVER_ID = 'iso-approver';
  process.env.APPROVER_TOKEN = 'iso-approver-token-that-32-chars!!';
  process.env.AUDIT_HMAC_KEYS = 'k1:iso-test-audit-key-that-32-chars!!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'7'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'iso-redaction-key-that-is-32-ch!!';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  config = loadConfig();
  pool = new Pool({ connectionString: DB_URL, max: 10 });
  await resetAndMigrate(pool);
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
});

afterEach(async () => {
  if (executor) await executor.stop();
  executor = null;
  // Nothing left for the next test.
  await pool.query(`UPDATE action_runs SET current_state = 'failed' WHERE current_state = 'approved'`);
});

afterAll(async () => { await pool.end(); });

it('an unexpected error while proving one run: that run is failed closed (NOT_EXECUTED, audited, logged); the others execute', async () => {
  const bad = await approved({ tag: 'bad-a' });
  const good = await Promise.all(['g1', 'g2', 'g3'].map(tag => approved({ tag })));
  const p = failingPool((sql, params) => sql.includes('audit_events WHERE action_run_id = $1') && mentions(params, bad.id), internal);
  const conn = connector();
  const errors = jest.spyOn(logger, 'error');
  try {
    start(p, conn);
    await waitFor('the genuine runs to execute', async () => (await Promise.all(good.map(g => stateOf(g.id)))).every(s => s.state === 'executed'));
    await waitFor('the broken run to be failed closed', async () => (await stateOf(bad.id)).state === 'failed');
  } finally {
    await executor!.stop();
    executor = null;
  }
  const steps = errors.mock.calls.map(c => c[0] as Record<string, unknown>);
  errors.mockRestore();
  expect(conn.tags.sort()).toEqual(['g1', 'g2', 'g3']);
  expect(await stateOf(bad.id)).toEqual({ state: 'failed', reason: ReasonCode.NOT_EXECUTED, check: 'executor_error' });
  expect(steps.find(s => s['step'] === 'executor_run_error')).toMatchObject({ runId: bad.id });
});

it('when even failing it closed fails: the run is skipped for a while (not retried in a loop); the others execute', async () => {
  const bad = await approved({ tag: 'bad-b' });
  const good = await Promise.all(['g4', 'g5', 'g6'].map(tag => approved({ tag })));
  let attempts = 0;
  const p = failingPool((_sql, params) => {
    if (!mentions(params, bad.id)) return false;
    attempts++;
    return true;
  }, internal);
  const conn = connector();
  const errors = jest.spyOn(logger, 'error');
  try {
    start(p, conn);
    await waitFor('the genuine runs to execute', async () => (await Promise.all(good.map(g => stateOf(g.id)))).every(s => s.state === 'executed'));
    const seen = attempts;
    await new Promise(r => setTimeout(r, 1000)); // 20 polls
    expect(attempts).toBe(seen);
  } finally {
    await executor!.stop();
    executor = null;
  }
  const steps = errors.mock.calls.map(c => c[0] as Record<string, unknown>);
  errors.mockRestore();
  expect(conn.tags.sort()).toEqual(['g4', 'g5', 'g6']);
  expect((await stateOf(bad.id)).state).toBe('approved');
  expect(steps.find(s => s['step'] === 'executor_run_quarantined')).toMatchObject({ runId: bad.id });
});

it('a transient conflict (40001) on one run: skipped briefly, not failed; executed once the conflict is gone', async () => {
  const flaky = await approved({ tag: 'flaky' });
  let failing = true;
  const p = failingPool((sql, params) => failing && sql.includes('audit_events WHERE action_run_id = $1') && mentions(params, flaky.id), serialization);
  const conn = connector();
  try {
    start(p, conn);
    await new Promise(r => setTimeout(r, 300));
    expect((await stateOf(flaky.id)).state).toBe('approved');
    failing = false;
    await waitFor('the run to execute', async () => (await stateOf(flaky.id)).state === 'executed', 40_000);
  } finally {
    await executor!.stop();
    executor = null;
  }
  expect(conn.tags).toEqual(['flaky']);
});

it('a connector that throws: the run is recorded (read: failed), the others execute', async () => {
  const boom = await approved({ tag: 'boom' });
  const good = await Promise.all(['g7', 'g8'].map(tag => approved({ tag })));
  const conn = connector(['boom']);
  try {
    start(pool, conn);
    await waitFor('every run to finish', async () => {
      const s = await Promise.all([boom, ...good].map(r => stateOf(r.id)));
      return s.every(x => x.state === 'executed' || x.state === 'failed' || x.state === 'outcome_unknown');
    });
  } finally {
    await executor!.stop();
    executor = null;
  }
  expect((await stateOf(boom.id)).state).toBe('failed');
  for (const g of good) expect((await stateOf(g.id)).state).toBe('executed');
  expect(conn.tags.filter(t => t === 'boom')).toHaveLength(1);
});

it('a write-class run whose connector throws: outcome_unknown (it may have taken effect)', async () => {
  const w = await seedRun(pool, config, {
    state: 'approved', toolName: 'test_write', actionClass: 'write', riskTier: 2, actorId: 'iso-agent', approvedBy: config.approverId,
    payload: { tag: 'boom-w', resource: 'test', id: randomUUID() },
  });
  const conn = connector(['boom-w']);
  try {
    start(pool, conn);
    await waitFor('the run to finish', async () => (await stateOf(w.id)).state !== 'approved' && (await stateOf(w.id)).state !== 'executing');
  } finally {
    await executor!.stop();
    executor = null;
  }
  expect((await stateOf(w.id)).state).toBe('outcome_unknown');
});
