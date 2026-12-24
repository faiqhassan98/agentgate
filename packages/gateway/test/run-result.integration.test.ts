/**
 * Integration tests for the agent result path:
 *   - tool output stored encrypted, returned only to the owning agent, size-capped, expiring
 *   - failure status/message kept and returned; status recorded in audit
 *   - write/destructive transient errors end in outcome_unknown; 4xx stays failed
 * All connector calls are mocked.
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, type GatewayConfig } from '../src/config';
import type { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { claimAndRun, type ExecutorConfig } from '../src/executor/worker';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { purgeExpiredOutputs, sweepNeverClaimed, sweepStaleExecuting } from '../src/sweeper';
import { RESULT_MAX_BYTES } from '../src/policy/limits';

const DB_URL = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

const AGENT_TOKEN    = 'result-agent-token-that-is-32chr';
const APPROVER_TOKEN = 'result-approver-tok-that-is-32ch';
const AGENT_ID       = 'result-agent-001';
const APPROVER_ID    = 'result-approver-001';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function execConfig(overrides: Partial<ExecutorConfig> = {}): ExecutorConfig {
  return {
    payloadKeys:             config.payloadKeys,
    auditHmacKeys:           config.auditHmacKeys,
    redactionHmacKey:        config.redactionHmacKey,
    retentionDays:           config.retentionDays,
    circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours:    config.resultRetentionHours,
    ...overrides,
  };
}

const unusedPolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [],
});

function app() { return createApp(config, pool, catalog, unusedPolicy); }

const TOOL_CLASS: Record<string, 'read' | 'write' | 'destructive'> = {
  test_read: 'read', test_write: 'write', test_destructive: 'destructive',
};

async function seedApprovedRun(
  toolName: string,
  actorId = AGENT_ID,
  opts: { unclaimedExecutingAgeSecs?: number } = {},
): Promise<{ id: string; correlationId: string }> {
  // Default: approved. With unclaimedExecutingAgeSecs: an auto-allowed run sitting in
  // executing, never claimed, whose updated_at is that many seconds old.
  const executing = opts.unclaimedExecutingAgeSecs !== undefined;
  const idemKey = `key-${randomUUID()}`;
  const payload = {};
  const aad = makeAad(actorId, idemKey, toolName, null);
  const { ciphertext, keyId } = encryptPayload(config.payloadKeys, JSON.stringify(payload), aad);
  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state,
        risk_tier, catalog_version, approved_by, ttl_expires_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, NULL, $10,
             clock_timestamp() + interval '5 minutes',
             clock_timestamp() - make_interval(secs => $11))
     RETURNING id, correlation_id`,
    [idemKey, randomUUID(), toolName, TOOL_CLASS[toolName], actorId,
     bindingHash(toolName, null, payload), ciphertext, keyId,
     executing ? 'executing' : 'approved', executing ? null : APPROVER_ID,
     opts.unclaimedExecutingAgeSecs ?? 0],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id };
}

function connector(result: ConnectorResult): GitHubConnector {
  return { call: jest.fn(async () => result) };
}

async function execute(toolName: string, result: ConnectorResult, cfg = execConfig(), actorId = AGENT_ID) {
  const run = await seedApprovedRun(toolName, actorId);
  expect(await claimAndRun(pool, cfg, catalog, connector(result))).toBe(true);
  return run;
}

async function getResult(correlationId: string, token = AGENT_TOKEN) {
  return request(app())
    .get(`/actions/${correlationId}/result`)
    .set('Authorization', `Bearer ${token}`);
}

async function runRow(id: string) {
  const { rows } = await pool.query<{
    current_state: string; result_encrypted: Buffer | null; result_key_id: string | null;
    result_expires_at: Date | null; result_too_large: boolean;
    failure_status: number | null; failure_message: string | null;
  }>(
    `SELECT current_state, result_encrypted, result_key_id, result_expires_at, result_too_large,
            failure_status, failure_message
       FROM action_runs WHERE id = $1`, [id],
  );
  return rows[0]!;
}

async function lastEvent(id: string) {
  const { rows } = await pool.query<{ event_type: string; reason_code: string | null; metadata: Record<string, unknown> }>(
    `SELECT event_type, metadata->>'reason' AS reason_code, metadata FROM audit_events
      WHERE action_run_id = $1 ORDER BY seq_no DESC LIMIT 1`, [id],
  );
  return rows[0]!;
}

async function breakerErrors(toolName: string): Promise<number> {
  const { rows } = await pool.query<{ error_count: number }>(
    `SELECT error_count FROM circuit_breaker WHERE tool_name = $1`, [toolName],
  );
  return rows[0]?.error_count ?? 0;
}

beforeAll(async () => {
  process.env.DATABASE_URL   = DB_URL;
  process.env.AGENT_ID       = AGENT_ID;
  process.env.AGENT_TOKEN    = AGENT_TOKEN;
  process.env.APPROVER_ID    = APPROVER_ID;
  process.env.APPROVER_TOKEN = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS          = 'k1:result-test-audit-key-32-chars!!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS             = `k1:${'c'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID    = 'k1';
  process.env.REDACTION_HMAC_KEY       = 'result-redaction-key-that-32-chr!';
  process.env.EXECUTOR_ENABLED         = 'false';

  config  = loadConfig();
  pool    = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

beforeEach(async () => {
  await pool.query(`DELETE FROM circuit_breaker`);
});

afterAll(async () => {
  await Promise.race([pool.end(), new Promise<void>(r => setTimeout(r, 10_000))]);
}, 15000);

// ---------------------------------------------------------------------------
// Item 1: stored output
// ---------------------------------------------------------------------------
describe('GET /actions/:id/result — output', () => {
  const OUTPUT = { number: 42, title: 'secret-marker-title', labels: ['a'] };

  it('returns the tool output to the owning agent; stored bytes are not plaintext', async () => {
    const { id, correlationId } = await execute('test_read', { ok: true, data: OUTPUT });

    const res = await getResult(correlationId);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body.state).toBe('executed');
    expect(res.body.output).toEqual(OUTPUT);
    expect(res.body.output_unavailable).toBeUndefined();

    const row = await runRow(id);
    expect(row.result_encrypted).not.toBeNull();
    expect(row.result_key_id).toBe('k1');
    expect(row.result_expires_at).not.toBeNull();
    expect(row.result_encrypted!.toString('utf8')).not.toContain('secret-marker-title');
  });

  it('another agent gets 404; an approver token gets 403', async () => {
    const { correlationId } = await execute('test_read', { ok: true, data: OUTPUT }, execConfig(), 'someone-else');
    expect((await getResult(correlationId)).status).toBe(404);
    expect((await getResult(correlationId, APPROVER_TOKEN)).status).toBe(403);
  });

  it('output over the size cap is not stored → output_unavailable too_large', async () => {
    const big = { blob: 'x'.repeat(RESULT_MAX_BYTES + 1) };
    const { id, correlationId } = await execute('test_read', { ok: true, data: big });

    const row = await runRow(id);
    expect(row.current_state).toBe('executed');
    expect(row.result_encrypted).toBeNull();
    expect(row.result_too_large).toBe(true);

    const res = await getResult(correlationId);
    expect(res.body.output).toBeUndefined();
    expect(res.body.output_unavailable).toBe('too_large');
  });

  it('past result_expires_at → expired, even before the purge has run', async () => {
    const { id, correlationId } = await execute('test_read', { ok: true, data: OUTPUT });
    await pool.query(
      `UPDATE action_runs SET result_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, [id],
    );
    expect((await runRow(id)).result_encrypted).not.toBeNull(); // ciphertext still present

    const res = await getResult(correlationId);
    expect(res.body.output).toBeUndefined();
    expect(res.body.output_unavailable).toBe('expired');
  });

  it('purgeExpiredOutputs clears ciphertext and key id, keeps result_expires_at; live outputs untouched', async () => {
    const expiredRun = await execute('test_read', { ok: true, data: OUTPUT });
    const liveRun    = await execute('test_read', { ok: true, data: OUTPUT });
    await pool.query(
      `UPDATE action_runs SET result_expires_at = clock_timestamp() - interval '1 hour' WHERE id = $1`,
      [expiredRun.id],
    );
    const before = (await runRow(expiredRun.id)).result_expires_at;

    const purged = await purgeExpiredOutputs(pool, 100, () => false);
    expect(purged).toBeGreaterThanOrEqual(1);

    const row = await runRow(expiredRun.id);
    expect(row.result_encrypted).toBeNull();
    expect(row.result_key_id).toBeNull();
    expect(row.result_expires_at).toEqual(before);
    expect((await getResult(expiredRun.correlationId)).body.output_unavailable).toBe('expired');

    expect((await runRow(liveRun.id)).result_encrypted).not.toBeNull();
    expect((await getResult(liveRun.correlationId)).body.output).toEqual(OUTPUT);
  });

  it('executed run with no stored output (pre-migration row) → not_stored', async () => {
    const { id, correlationId } = await execute('test_read', { ok: true, data: OUTPUT });
    await pool.query(
      `UPDATE action_runs SET result_encrypted = NULL, result_key_id = NULL, result_expires_at = NULL WHERE id = $1`,
      [id],
    );
    const res = await getResult(correlationId);
    expect(res.body.output).toBeUndefined();
    expect(res.body.output_unavailable).toBe('not_stored');
  });

  it('forced encryption failure → run still executed, no output, not_stored', async () => {
    // Active key id points at nothing, so encryptPayload throws. The k1 key stays in the
    // ring, so the stored payload (encrypted with k1) still decrypts for execution.
    const broken = execConfig({
      payloadKeys: { keys: config.payloadKeys.keys, activeKeyId: 'missing-key' } as GatewayConfig['payloadKeys'],
    });
    const { id, correlationId } = await execute('test_read', { ok: true, data: OUTPUT }, broken);

    const row = await runRow(id);
    expect(row.current_state).toBe('executed');
    expect(row.result_encrypted).toBeNull();
    expect(row.result_expires_at).toBeNull();
    expect((await lastEvent(id)).event_type).toBe('executed');

    const res = await getResult(correlationId);
    expect(res.body.state).toBe('executed');
    expect(res.body.output).toBeUndefined();
    expect(res.body.output_unavailable).toBe('not_stored');
  });

  it('non-executed runs carry no output fields', async () => {
    const { correlationId } = await execute('test_read', { ok: false, transient: false, statusCode: 404, message: 'Not Found' });
    const res = await getResult(correlationId);
    expect(res.body.state).toBe('failed');
    expect(res.body.output).toBeUndefined();
    expect(res.body.output_unavailable).toBeUndefined();
  });

  it('agentgate_verifier cannot read result_encrypted', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      await expect(client.query('SELECT result_encrypted FROM action_runs LIMIT 1'))
        .rejects.toThrow(/permission denied/);
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });
});

// ---------------------------------------------------------------------------
// Item 2: failure details
// ---------------------------------------------------------------------------
describe('GET /actions/:id/result — failure details', () => {
  it('returns status code and sanitized message; audit records status_code but not the message', async () => {
    const { id, correlationId } = await execute('test_read', {
      ok: false, transient: false, statusCode: 422, message: 'Validation Failed',
    });

    const res = await getResult(correlationId);
    expect(res.body.state).toBe('failed');
    expect(res.body.reason_code).toBe(ReasonCode.EXECUTION_FAILED);
    expect(res.body.failure).toEqual({ status_code: 422, message: 'Validation Failed' });

    const ev = await lastEvent(id);
    expect(ev.event_type).toBe('failed');
    expect(ev.metadata['status_code']).toBe(422);
    expect(JSON.stringify(ev.metadata)).not.toContain('Validation Failed');
  });

  it('connector message with control chars and excess length is sanitized before storage', async () => {
    const { id, correlationId } = await execute('test_read', {
      ok: false, transient: false, statusCode: 400, message: `bad\r\ninput ${'y'.repeat(1000)}`,
    });
    const row = await runRow(id);
    expect(row.failure_message!.length).toBeLessThanOrEqual(300);
    expect(row.failure_message).not.toMatch(/[\r\n]/);
    expect(row.failure_message!.startsWith('bad input ')).toBe(true);
    expect((await getResult(correlationId)).body.failure.status_code).toBe(400);
  });

  it('network error has no status code; message is returned without one', async () => {
    const { correlationId } = await execute('test_read', {
      ok: false, transient: true, message: 'GitHub request failed',
    });
    const res = await getResult(correlationId);
    expect(res.body.failure).toEqual({ message: 'GitHub request failed' });
  });
});

// ---------------------------------------------------------------------------
// Item 3: indeterminate outcomes for side-effecting tools
// ---------------------------------------------------------------------------
describe('executor — outcome_unknown for write/destructive transient errors', () => {
  it.each([
    ['test_write',       { ok: false, transient: true, statusCode: 503, message: 'Service Unavailable' }],
    ['test_write',       { ok: false, transient: true, message: 'GitHub request timed out' }],
    ['test_write',       { ok: false, transient: true, message: 'GitHub request failed' }],
    ['test_destructive', { ok: false, transient: true, statusCode: 502, message: 'Bad Gateway' }],
  ] as const)('%s %j → outcome_unknown, breaker counts it', async (tool, result) => {
    const { id, correlationId } = await execute(tool, result);

    expect((await runRow(id)).current_state).toBe('outcome_unknown');
    const ev = await lastEvent(id);
    expect(ev.event_type).toBe('outcome_unknown');
    expect(ev.reason_code).toBe(ReasonCode.EXECUTION_OUTCOME_UNKNOWN);
    expect(await breakerErrors(tool)).toBe(1);

    const res = await getResult(correlationId);
    expect(res.body.state).toBe('outcome_unknown');
    expect(res.body.reason_code).toBe(ReasonCode.EXECUTION_OUTCOME_UNKNOWN);
    expect(res.body.failure.message).toBe(result.message);
  });

  it('write 404 → failed, breaker not incremented', async () => {
    const { id } = await execute('test_write', { ok: false, transient: false, statusCode: 404, message: 'Not Found' });
    expect((await runRow(id)).current_state).toBe('failed');
    expect((await lastEvent(id)).reason_code).toBe(ReasonCode.EXECUTION_FAILED);
    expect(await breakerErrors('test_write')).toBe(0);
  });

  it('read 503 → failed (safe to retry), breaker incremented', async () => {
    const { id } = await execute('test_read', { ok: false, transient: true, statusCode: 503, message: 'Service Unavailable' });
    expect((await runRow(id)).current_state).toBe('failed');
    expect((await lastEvent(id)).reason_code).toBe(ReasonCode.EXECUTION_FAILED);
    expect(await breakerErrors('test_read')).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Item 4: the never-claimed sweep vs a real worker
// ---------------------------------------------------------------------------
describe('sweepNeverClaimed vs claimAndRun', () => {
  const STALE_SECS = 60;
  const sweepCfg = () => ({
    sweeperIntervalMs: 5000, sweeperBatchSize: 100, executingStaleSeconds: STALE_SECS,
    auditHmacKeys: config.auditHmacKeys, retentionDays: config.retentionDays,
  });

  // An auto-allowed run waiting in executing, unclaimed, older than the stale threshold.
  async function seedStaleUnclaimed(): Promise<string> {
    const { id } = await seedApprovedRun('test_read', AGENT_ID, { unclaimedExecutingAgeSecs: STALE_SECS + 30 });
    return id;
  }

  it('sweeper fails it first → worker finds nothing and never calls the connector', async () => {
    const id = await seedStaleUnclaimed();
    expect(await sweepNeverClaimed(pool, sweepCfg())).toBe(1);
    expect((await runRow(id)).current_state).toBe('failed');
    expect((await lastEvent(id)).reason_code).toBe(ReasonCode.NOT_EXECUTED);

    const conn = connector({ ok: true, data: {} });
    expect(await claimAndRun(pool, execConfig(), catalog, conn)).toBe(false);
    expect((conn.call as jest.Mock).mock.calls.length).toBe(0);
  });

  it('worker claims it first → sweeps during the in-flight call leave it alone; it ends executed', async () => {
    const id = await seedStaleUnclaimed();

    let release!: () => void;
    let entered!: () => void;
    const inCall = new Promise<void>(r => { entered = r; });
    const gate = new Promise<void>(r => { release = r; });
    const conn: GitHubConnector = {
      call: jest.fn(async (): Promise<ConnectorResult> => { entered(); await gate; return { ok: true, data: { done: 1 } }; }),
    };

    const running = claimAndRun(pool, execConfig(), catalog, conn);
    await inCall; // claim committed: execution_claimed_at set, updated_at reset

    expect(await sweepNeverClaimed(pool, sweepCfg())).toBe(0);
    expect(await sweepStaleExecuting(pool, sweepCfg())).toBe(0);
    expect((await runRow(id)).current_state).toBe('executing');

    release();
    expect(await running).toBe(true);
    expect((await runRow(id)).current_state).toBe('executed');
  });
});
