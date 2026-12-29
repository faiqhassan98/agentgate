/**
 * Integration tests: what must not happen without its audit event, and what the
 * executor may record for a claim.
 *
 *  - Evidence export fails closed: no evidence_exported event, no bundle (503 + Retry-After).
 *  - An idempotency mismatch whose audit write hits a database outage answers 503
 *    (the agent retries and the event is written), not 409 without the event.
 *  - The approver detail view's audit failure answers 503 with Retry-After.
 *  - A queued executor outcome applies only to the run under exactly the claim
 *    (execution_claimed_at, microsecond precision) it was recorded for.
 *
 * "Database unavailable" here is a lock on the audit chain head held past the
 * app pool's lock_timeout (55P03, a 503 condition like a dropped connection).
 */
import { Pool } from 'pg';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { createApp } from '../src/app';
import { loadConfig, type GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import type { ToolCatalog } from '../src/tools/registry';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { OutcomeQueue, type PendingOutcome } from '../src/executor/worker';

const DB_URL = testDatabaseUrl();
const AGENT_TOKEN = 'failclosed-agent-token-32-chars!!';
const APPROVER_TOKEN = 'failclosed-approver-token-32-chars';
const AGENT_ID = 'failclosed-agent';
const APPROVER_ID = 'failclosed-approver';

let admin: Pool;
let appPool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

const blockPolicy: PolicyFn = async () => ({
  event: { type: 'policy_block', reason: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED },
  verdicts: [{ rule: 'resourceAllowlist', outcome: 'block', reason: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED }],
});
const escalatePolicy: PolicyFn = async () => ({
  event: { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  verdicts: [{ rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }],
});

const agent = { Authorization: `Bearer ${AGENT_TOKEN}` };
const approver = { Authorization: `Bearer ${APPROVER_TOKEN}` };

/** Runs fn while the audit chain head is locked, so every audit write times out (55P03). */
async function withChainHeadLocked<T>(fn: () => Promise<T>): Promise<T> {
  const c = await admin.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT 1 FROM audit_chain_head WHERE id = 1 FOR UPDATE');
    return await fn();
  } finally {
    await c.query('ROLLBACK').catch(() => undefined);
    c.release();
  }
}

async function count(sql: string, params: unknown[]): Promise<number> {
  const { rows } = await admin.query<{ n: string }>(sql, params);
  return Number(rows[0]!.n);
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = AGENT_ID;
  process.env.AGENT_TOKEN = AGENT_TOKEN;
  process.env.APPROVER_ID = APPROVER_ID;
  process.env.APPROVER_TOKEN = APPROVER_TOKEN;
  process.env.AUDIT_HMAC_KEYS = 'k1:failclosed-audit-key-that-32-chars!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'c'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'failclosed-redaction-key-32-chars!';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  config = loadConfig();
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  appPool = new Pool({ connectionString: DB_URL, max: 10, options: '-c lock_timeout=300' });
  await resetAndMigrate(admin);
});

afterAll(async () => {
  await appPool.end();
  await admin.end();
});

describe('evidence export fails closed', () => {
  it('no evidence_exported event → 503 + Retry-After and no bundle; with the event → 200', async () => {
    const app = createApp(config, appPool, catalog, blockPolicy);
    const p = await request(app).post('/actions').set(agent).send({ idempotency_key: `ev-${randomUUID()}`, tool_name: 'test_write', payload: {} });
    expect(p.body.status).toBe('blocked');
    const id = p.body.correlation_id as string;
    const exported = `SELECT count(*)::text AS n FROM audit_events WHERE event_type = 'evidence_exported'`;
    const from = new Date(Date.now() - 3_600_000).toISOString();
    const to = new Date(Date.now() + 3_600_000).toISOString();

    await withChainHeadLocked(async () => {
      const single = await request(app).get(`/actions/${id}/evidence`).set(approver);
      expect(single.status).toBe(503);
      expect(single.headers['retry-after']).toBe('1');
      expect(single.body).toEqual({ error: 'UNAVAILABLE' });

      const range = await request(app).get(`/agents/${AGENT_ID}/evidence`).query({ from, to }).set(approver);
      expect(range.status).toBe(503);
      expect(range.headers['retry-after']).toBe('1');
      expect(range.body).toEqual({ error: 'UNAVAILABLE' });
    });
    expect(await count(exported, [])).toBe(0);

    const ok = await request(app).get(`/actions/${id}/evidence`).set(approver);
    expect(ok.status).toBe(200);
    expect(ok.body.runs).toHaveLength(1);
    expect(await count(exported, [])).toBe(1); // written before the bundle was returned
  });
});

describe('503 instead of answering without the audit event', () => {
  it('idempotency mismatch during an outage → 503 + Retry-After; the retry records the mismatch (409)', async () => {
    const app = createApp(config, appPool, catalog, blockPolicy);
    const key = `idem-${randomUUID()}`;
    expect((await request(app).post('/actions').set(agent).send({ idempotency_key: key, tool_name: 'test_write', payload: {} })).status).toBe(200);
    const mismatches = `SELECT count(*)::text AS n FROM audit_events WHERE event_type = 'idempotency_mismatch'`;

    const during = await withChainHeadLocked(() =>
      request(app).post('/actions').set(agent).send({ idempotency_key: key, tool_name: 'test_read', payload: {} }));
    expect(during.status).toBe(503);
    expect(during.headers['retry-after']).toBe('1');
    expect(await count(mismatches, [])).toBe(0);

    const after = await request(app).post('/actions').set(agent).send({ idempotency_key: key, tool_name: 'test_read', payload: {} });
    expect(after.status).toBe(409);
    expect(await count(mismatches, [])).toBe(1);
  });

  it('approver detail view whose detail_viewed write fails → 503 with Retry-After, no payload', async () => {
    const app = createApp(config, appPool, catalog, escalatePolicy);
    const p = await request(app).post('/actions').set(agent).send({ idempotency_key: `det-${randomUUID()}`, tool_name: 'test_write', payload: {} });
    expect(p.status).toBe(202);
    const r = await withChainHeadLocked(() => request(app).get(`/approval/${p.body.correlation_id}/detail`).set(approver));
    expect(r.status).toBe(503);
    expect(r.headers['retry-after']).toBe('1');
    expect(r.body.payload).toBeUndefined();
  });
});

describe('queued executor outcomes apply only to their own claim', () => {
  const CLAIM = '2026-12-29T10:00:00.123456Z';

  /** A run executing under a claim made at CLAIM (no audit trail needed for these checks). */
  async function executingRun(state: 'executing' | 'outcome_unknown' = 'executing'): Promise<string> {
    const idem = `claim-${randomUUID()}`;
    const payload = {};
    const aad = makeAad(AGENT_ID, idem, 'test_write', null);
    const { ciphertext, keyId } = encryptPayload(config.payloadKeys, JSON.stringify(payload), aad);
    const { rows } = await admin.query<{ id: string }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, payload_encrypted,
          payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, execution_claimed_at)
       VALUES ($1, $2, 'test_write', 'write', $3, $4, $5, $6, 'executing', 2,
               clock_timestamp() + interval '5 minutes', NULL, $7::timestamptz)
       RETURNING id`,
      [idem, randomUUID(), AGENT_ID, bindingHash('test_write', null, payload), ciphertext, keyId, CLAIM],
    );
    const id = rows[0]!.id;
    if (state === 'outcome_unknown') await admin.query(`UPDATE action_runs SET current_state = 'outcome_unknown' WHERE id = $1`, [id]);
    return id;
  }

  async function stateAndReason(id: string): Promise<{ state: string; reason: string | null }> {
    const { rows } = await admin.query<{ state: string; reason: string | null }>(
      `SELECT ar.current_state AS state,
              (SELECT metadata->>'reason' FROM audit_events WHERE action_run_id = ar.id AND metadata ? 'to'
                ORDER BY seq_no DESC LIMIT 1) AS reason
         FROM action_runs ar WHERE ar.id = $1`, [id]);
    return rows[0]!;
  }

  async function flushOne(o: PendingOutcome): Promise<void> {
    const q = new OutcomeQueue();
    q.push(o);
    expect(await q.flush(appPool, config, catalog)).toBe('available');
    expect(q.size).toBe(0);
  }

  const notExecuted = (runId: string, claimedAt: string): PendingOutcome =>
    ({ kind: 'not_executed', runId, claimedAt, reason: ReasonCode.NOT_EXECUTED, error: 'claim commit outcome unknown' });

  it('"not executed" for exactly this claim → failed NOT_EXECUTED', async () => {
    const id = await executingRun();
    await flushOne(notExecuted(id, CLAIM));
    expect(await stateAndReason(id)).toEqual({ state: 'failed', reason: 'NOT_EXECUTED' });
  });

  it('"not executed" for another claim (a different executor claimed the run) writes nothing, down to the microsecond', async () => {
    const id = await executingRun();
    await flushOne(notExecuted(id, '2026-12-29T10:00:00.123457Z'));
    await flushOne(notExecuted(id, '2026-12-29T10:00:00.123Z'));
    expect(await stateAndReason(id)).toEqual({ state: 'executing', reason: null });
  });

  it('"not executed" never applies once the run left executing (e.g. the stale sweeper marked it outcome_unknown)', async () => {
    const id = await executingRun('outcome_unknown');
    await flushOne(notExecuted(id, CLAIM));
    expect((await stateAndReason(id)).state).toBe('outcome_unknown');
  });

  it('a queued result for this claim lands as a late result on outcome_unknown', async () => {
    const id = await executingRun('outcome_unknown');
    const run = {
      id, toolName: 'test_write', actionClass: 'write' as const, currentState: 'executing' as const,
      payloadEncrypted: Buffer.alloc(0), payloadKeyId: 'k1', payloadHash: '0'.repeat(64), actorId: AGENT_ID,
      idempotencyKey: 'x', catalogVersion: null, quorumThreshold: 1,
    };
    await flushOne({ kind: 'result', run, claimedAt: CLAIM, result: { ok: true, data: { n: 1 } } });
    expect((await stateAndReason(id)).state).toBe('executed');
    const { rows } = await admin.query<{ late: boolean }>(
      `SELECT (metadata->>'late')::boolean AS late FROM audit_events WHERE action_run_id = $1 AND event_type = 'executed'`, [id]);
    expect(rows).toEqual([{ late: true }]);
  });

  it('while the database is unavailable the outcome stays queued', async () => {
    const id = await executingRun();
    const q = new OutcomeQueue();
    q.push(notExecuted(id, CLAIM));
    await withChainHeadLocked(async () => {
      expect(await q.flush(appPool, config, catalog)).toBe('unavailable');
    });
    expect(q.runIds()).toEqual([id]);
    expect(await q.flush(appPool, config, catalog)).toBe('available');
    expect((await stateAndReason(id)).state).toBe('failed');
  });
});
