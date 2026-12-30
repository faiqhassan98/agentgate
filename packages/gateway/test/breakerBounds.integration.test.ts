/**
 * circuit_breaker and rate_cap against the database login (agentgate_app, no
 * keys), which can write both tables (the gateway upserts them):
 *  - reproduced on fad9bdf: a count at 2147483647 made the next increment fail
 *    with "integer out of range" (the breaker update runs in the executor's
 *    outcome transaction, so the outcome couldn't be recorded); a trip with no
 *    end or one in the year 3000 blocked the tool for good; a future
 *    last_error_at kept an ended trip from re-arming;
 *  - migration 030 bounds every value and removes rows already outside them;
 *  - the writers cap their counters and overwrite values the gateway never
 *    writes; the reads ignore a trip longer than CIRCUIT_BREAKER_RESET_SECONDS;
 *  - a breaker update that fails anyway never stops an outcome being recorded.
 * The writer tests run on a database at migration 029 too, where the login
 * could still store any value.
 */
import { join } from 'node:path';
import { Pool, type PoolClient } from 'pg';
import { resetAndMigrate, applyMigration } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { loadConfig, type GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import { recordConnectorFailure } from '../src/connectors/circuitBreakerWriter';
import { circuitBreakerRule } from '../src/policy/rules/circuitBreaker';
import { rateCapRule } from '../src/policy/rules/rateCap';
import { claimAndRun } from '../src/executor/worker';
import type { ConnectorResult, GitHubConnector } from '../src/connectors/types';
import { purgeRateCap } from '../src/sweeper';
import { RATE_COUNT_MAX } from '../src/policy/limits';

const DB_URL = testDatabaseUrl();
const APP_PW = 'breaker-bounds-app-pw-not-a-secret';
const RESET = 300;

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

async function onClient<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
  const c = await app.connect();
  try {
    await c.query('BEGIN');
    const out = await fn(c);
    await c.query('COMMIT');
    return out;
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally { c.release(); }
}

async function breaker(tool: string): Promise<{ error_count: number; tripped: boolean; reset_at: Date | null } | undefined> {
  const { rows } = await admin.query('SELECT error_count, tripped, reset_at FROM circuit_breaker WHERE tool_name = $1', [tool]);
  return rows[0] as { error_count: number; tripped: boolean; reset_at: Date | null } | undefined;
}

async function connectApp(): Promise<void> {
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
}

beforeAll(() => {
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'bb-agent', AGENT_TOKEN: 'bb-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'bb-approver', APPROVER_TOKEN: 'bb-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: 'k1:bb-audit-key-that-is-32-chars!!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'e'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: 'bb-redaction-key-that-32-chars!!',
    EXECUTOR_ENABLED: 'false',
  });
  config = loadConfig();
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
  admin = new Pool({ connectionString: DB_URL, max: 4 });
});
afterAll(async () => {
  await app?.end();
  await admin.end();
});

// ─────────────────────────────────────────────────────────────────────────────
describe('at migration 029 (the login could store any value)', () => {
  beforeAll(async () => {
    await resetAndMigrate(admin, { upTo: '029' });
    await connectApp();
  });
  afterAll(async () => { await app.end(); });

  it('a breaker count at 2147483647: the next failure is counted, not "integer out of range" (fad9bdf)', async () => {
    await app.query(`INSERT INTO circuit_breaker (tool_name, error_count, last_error_at) VALUES ('t-max', 2147483647, clock_timestamp())`);
    const r = await onClient(c => recordConnectorFailure(c, 't-max', RESET));
    expect(r.errorCount).toBe(1); // a count the gateway never writes starts a fresh window
  });

  it('a rate count at 2147483647: the next read is counted (escalates), not "integer out of range" (fad9bdf)', async () => {
    await app.query(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
                     VALUES ('rc-max', 'read_tool', date_trunc('minute', clock_timestamp()), 2147483647)`);
    const v = await onClient(c => rateCapRule(c, 'rc-max', 'read_tool', 'read', null));
    expect(v.outcome).toBe('escalate');
    const { rows } = await admin.query(`SELECT action_count FROM rate_cap WHERE actor_id = 'rc-max'`);
    expect(rows[0].action_count).toBe(RATE_COUNT_MAX);
  });

  it('an ended trip with last_error_at in the year 3000 re-arms: five failures trip it again (fad9bdf: never)', async () => {
    await app.query(`INSERT INTO circuit_breaker (tool_name, error_count, last_error_at, tripped, tripped_at, reset_at)
                     VALUES ('t-future', 4, '3000-01-01', true, clock_timestamp() - interval '10 minutes', clock_timestamp() - interval '5 minutes')`);
    let last = { nowTripped: false, errorCount: 0 };
    for (let i = 0; i < 5; i++) last = await onClient(c => recordConnectorFailure(c, 't-future', RESET));
    expect(last).toEqual({ nowTripped: true, errorCount: 5 });
    const b = await breaker('t-future');
    expect(b!.reset_at!.getTime()).toBeGreaterThan(Date.now());
    expect(b!.reset_at!.getTime()).toBeLessThanOrEqual(Date.now() + (RESET + 5) * 1000);
  });

  it('a trip with no end, or one in the year 3000, blocks nothing (fad9bdf: blocked for good), and the writer re-arms it', async () => {
    await app.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped, reset_at) VALUES ('t-null', 5, true, NULL), ('t-3000', 5, true, '3000-01-01')`);
    for (const t of ['t-null', 't-3000']) {
      expect((await onClient(c => circuitBreakerRule(c, t, null, RESET))).outcome).toBe('allow');
    }
    const r = await onClient(c => recordConnectorFailure(c, 't-3000', RESET));
    expect(r.nowTripped).toBe(false); // re-armed: a fresh window, counting from 1
    expect((await breaker('t-3000'))!.reset_at).toBeNull();
  });

  it('a genuine trip still blocks', async () => {
    for (let i = 0; i < 5; i++) await onClient(c => recordConnectorFailure(c, 't-real', RESET));
    expect((await onClient(c => circuitBreakerRule(c, 't-real', null, RESET))).outcome).toBe('block');
  });

  it('migration 030 removes the rows outside its bounds and keeps the rest', async () => {
    await admin.query('DELETE FROM circuit_breaker; DELETE FROM rate_cap');
    await app.query(`INSERT INTO circuit_breaker (tool_name, error_count, last_error_at, tripped, tripped_at, reset_at) VALUES
      ('ok-idle', 2, clock_timestamp(), false, NULL, NULL),
      ('ok-trip', 5, clock_timestamp(), true, clock_timestamp(), clock_timestamp() + interval '5 minutes'),
      ('bad-count', 2147483647, NULL, false, NULL, NULL),
      ('bad-noend', 5, NULL, true, NULL, NULL),
      ('bad-3000', 5, NULL, true, NULL, '3000-01-01'),
      ('bad-lasterr', 1, '3000-01-01', false, NULL, NULL),
      ('bad-inf', 1, 'infinity', false, NULL, NULL)`);
    await app.query(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count) VALUES
      ('ok', 't', date_trunc('minute', clock_timestamp()), 3),
      ('bad-count', 't', date_trunc('minute', clock_timestamp()), 2147483647),
      ('bad-future', 't', '2999-01-01', 1),
      ('bad-neg', 't', date_trunc('minute', clock_timestamp()), -5)`);
    await applyMigration(admin, '030');
    const { rows: b } = await admin.query<{ tool_name: string }>('SELECT tool_name FROM circuit_breaker ORDER BY 1');
    expect(b.map(r => r.tool_name)).toEqual(['ok-idle', 'ok-trip']);
    const { rows: r } = await admin.query<{ actor_id: string }>('SELECT actor_id FROM rate_cap ORDER BY 1');
    expect(r.map(x => x.actor_id)).toEqual(['ok']);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
describe('migration 030: the database refuses values the gateway never writes', () => {
  beforeAll(async () => {
    await resetAndMigrate(admin);
    await connectApp();
  });

  const refused = (sql: string) => expect(app.query(sql)).rejects.toThrow(/circuit_breaker|rate_cap|check constraint/);

  it('circuit_breaker', async () => {
    await refused(`INSERT INTO circuit_breaker (tool_name, error_count) VALUES ('x1', 2147483647)`);
    await refused(`INSERT INTO circuit_breaker (tool_name, error_count) VALUES ('x2', -1)`);
    await refused(`INSERT INTO circuit_breaker (tool_name, tripped) VALUES ('x3', true)`);
    await refused(`INSERT INTO circuit_breaker (tool_name, tripped, reset_at) VALUES ('x4', true, '3000-01-01')`);
    await refused(`INSERT INTO circuit_breaker (tool_name, tripped, reset_at) VALUES ('x5', true, clock_timestamp() + interval '25 hours')`);
    await refused(`INSERT INTO circuit_breaker (tool_name, last_error_at) VALUES ('x6', '3000-01-01')`);
    await refused(`INSERT INTO circuit_breaker (tool_name, last_error_at) VALUES ('x7', 'infinity')`);
    await refused(`INSERT INTO circuit_breaker (tool_name, tripped, tripped_at, reset_at)
                   VALUES ('x8', true, clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`);
    await refused(`INSERT INTO circuit_breaker (tool_name, tripped, tripped_at, reset_at)
                   VALUES ('x9', true, clock_timestamp(), clock_timestamp() - interval '1 minute')`);
    // Within the bounds: accepted (a trip of up to a day; the gateway ignores longer than its own setting).
    await expect(app.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped, tripped_at, reset_at)
                            VALUES ('ok', 1000, true, clock_timestamp(), clock_timestamp() + interval '23 hours')`)).resolves.toBeDefined();
    await refused(`UPDATE circuit_breaker SET error_count = 1001 WHERE tool_name = 'ok'`);
    await refused(`UPDATE circuit_breaker SET reset_at = '3000-01-01' WHERE tool_name = 'ok'`);
    await admin.query('DELETE FROM circuit_breaker');
  });

  it('rate_cap', async () => {
    await refused(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count) VALUES ('a', 't', date_trunc('minute', clock_timestamp()), 2147483647)`);
    await refused(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count) VALUES ('a', 't', date_trunc('minute', clock_timestamp()), -1)`);
    await refused(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count) VALUES ('a', 't', clock_timestamp() + interval '1 hour', 1)`);
    await refused(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count) VALUES ('a', 't', 'infinity', 1)`);
    await expect(app.query(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
                            VALUES ('a', 't', date_trunc('minute', clock_timestamp()), ${RATE_COUNT_MAX})`)).resolves.toBeDefined();
    await refused(`UPDATE rate_cap SET window_start = '3000-01-01' WHERE actor_id = 'a'`);
    await admin.query('DELETE FROM rate_cap');
  });

  it('the sweeper removes rate windows ahead of the clock (if any were left)', async () => {
    await admin.query(`BEGIN; SET LOCAL session_replication_role = replica;
      INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count) VALUES ('f', 't', clock_timestamp() + interval '1 day', 5), ('n', 't', date_trunc('minute', clock_timestamp()), 5);
      COMMIT`);
    expect(await purgeRateCap(admin, 100)).toBe(1);
    const { rows } = await admin.query<{ actor_id: string }>('SELECT actor_id FROM rate_cap');
    expect(rows.map(r => r.actor_id)).toEqual(['n']);
    await admin.query('DELETE FROM rate_cap');
  });

  it('a breaker update that fails never stops the outcome being recorded', async () => {
    // Make every breaker write fail, as any database state the writer can't handle would.
    await admin.query(`CREATE FUNCTION zz_breaker_fail() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'breaker write refused (test)'; END $$`);
    await admin.query('CREATE TRIGGER zz_breaker_fail BEFORE INSERT OR UPDATE ON circuit_breaker FOR EACH ROW EXECUTE FUNCTION zz_breaker_fail()');
    try {
      const run = await seedRun(admin, config, {
        state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, payload: {},
        actorId: 'bb-agent', approvedBy: 'bb-approver', catalogVersion: null,
      });
      const conn: GitHubConnector = { call: async (): Promise<ConnectorResult> => ({ ok: false, transient: true, message: 'upstream 503', statusCode: 503 }) };
      const exec = {
        payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
        retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
        resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode, approverId: config.approverId,
        executionWindowSecs: config.executionWindowSecs,
      };
      await claimAndRun(admin, exec, catalog, conn);
      const { rows } = await admin.query<{ current_state: string; failure_status: number | null }>(
        'SELECT current_state, failure_status FROM action_runs WHERE id = $1', [run.id]);
      // fad9bdf: the outcome transaction failed with the breaker write, and the outcome was queued for ever.
      expect(rows[0]).toEqual({ current_state: 'failed', failure_status: 503 });
      expect(await breaker('test_read')).toBeUndefined();
    } finally {
      await admin.query('DROP TRIGGER zz_breaker_fail ON circuit_breaker; DROP FUNCTION zz_breaker_fail()');
    }
  });
});
