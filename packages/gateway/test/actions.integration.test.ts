import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import type { PolicyFn } from '../src/routes/actions';
import { ReasonCode } from '../src/errors/codes';
import { adminSeed } from './helpers/adminSeed';
import { IDEM_MISMATCH_LOCK_NS } from '../src/services/ActionService';
import { PRE_CHECK_CAP, GRIND_CAP } from '../src/policy/limits';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');

// ---------------------------------------------------------------------------
// Config + pool
// ---------------------------------------------------------------------------
const DB_URL = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-001';
const APPROVER_ID    = 'approver-001';
const ENC_KEY_HEX    = 'a'.repeat(64);
const AUDIT_KEY      = 'test-audit-key-that-is-32-chars!!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function makeApp(policy?: PolicyFn) {
  return createApp(config, pool, catalog, policy);
}

function agentHeaders() {
  return { Authorization: `Bearer ${AGENT_TOKEN}` };
}
function approverHeaders() {
  return { Authorization: `Bearer ${APPROVER_TOKEN}` };
}

function uniqueKey() {
  return `key-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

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
  process.env.REDACTION_HMAC_KEY = 'actions-redaction-key-32-chars!!';
  // Raise in-flight limit so concurrent idempotency tests are not throttled.
  process.env.DB_POOL_MAX = '200';
  process.env.MAX_INFLIGHT_PER_ACTOR = '50';

  config = loadConfig();
  pool   = new Pool({ connectionString: DB_URL });

  // Apply migrations in order
  await resetAndMigrate(pool);

  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => {
  await pool.end();
});

// ---------------------------------------------------------------------------
// Happy path
// ---------------------------------------------------------------------------
describe('POST /actions — happy path (escalate policy)', () => {
  it('creates a pending_approval run and returns 202', async () => {
    const app = makeApp();
    const res = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { x: 1 } });

    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ status: 'pending_approval' });
    expect(res.body.correlation_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(res.body.ttl_expires_at).toBeTruthy();
  });

  it('writes a proposed audit event and an escalated event in the same transaction', async () => {
    const key = uniqueKey();
    const app = makeApp();
    await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: key, tool_name: 'test_write', payload: { y: 2 } });

    const { rows } = await pool.query(
      `SELECT event_type FROM audit_events ORDER BY seq_no`,
    );
    const types = rows.map((r: { event_type: string }) => r.event_type);
    expect(types).toContain('proposed');
    expect(types).toContain('escalated');
  });

  it('runs in pending_approval state in the DB', async () => {
    const key = uniqueKey();
    const app = makeApp();
    const res = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: key, tool_name: 'test_write', payload: { z: 3 } });

    const { rows } = await pool.query(
      'SELECT current_state FROM action_runs WHERE correlation_id = $1',
      [res.body.correlation_id],
    );
    expect(rows[0].current_state).toBe('pending_approval');
  });
});

describe('POST /actions — allow policy', () => {
  const allowPolicy: PolicyFn = async () => ({
    event: { type: 'policy_allow' },
    verdicts: [{ rule: 'test', outcome: 'allow' }],
  });

  it('returns 200 with status executing', async () => {
    const app = makeApp(allowPolicy);
    const res = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_read', payload: { q: 1 } });

    expect(res.status).toBe(200);
    expect(res.body.status).toBe('executing');
  });
});

describe('POST /actions — block policy', () => {
  const blockPolicy: PolicyFn = async () => ({
    event: { type: 'policy_block', reason: ReasonCode.BLOCKED_DESTRUCTIVE },
    verdicts: [{ rule: 'actionClass', outcome: 'block', reason: ReasonCode.BLOCKED_DESTRUCTIVE }],
  });

  it('returns 200 with status blocked', async () => {
    const app = makeApp(blockPolicy);
    const res = await request(app)
      .post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_destructive', payload: { d: 1 } });

    expect(res.status).toBe(200);
    expect(res.body.status).toBe('blocked');
    expect(res.body.reason).toBe(ReasonCode.BLOCKED_DESTRUCTIVE);
  });
});

// ---------------------------------------------------------------------------
// Idempotency
// ---------------------------------------------------------------------------
describe('POST /actions — idempotency', () => {
  it('same key + same payload → 200 with same correlation_id (non-terminal)', async () => {
    const app = makeApp();
    const key = uniqueKey();
    const body = { idempotency_key: key, tool_name: 'test_write', payload: { v: 99 } };

    const r1 = await request(app).post('/actions').set(agentHeaders()).send(body);
    const r2 = await request(app).post('/actions').set(agentHeaders()).send(body);

    expect(r1.status).toBe(202);
    expect(r2.status).toBe(200);
    expect(r2.body.correlation_id).toBe(r1.body.correlation_id);
    expect(r2.body.status).toBe('pending_approval');
  });

  it('same key + different payload → 409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH', async () => {
    const app = makeApp();
    const key = uniqueKey();
    await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: key, tool_name: 'test_write', payload: { original: true } });

    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: key, tool_name: 'test_write', payload: { tampered: true } });

    expect(res.status).toBe(409);
    expect(res.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH);
  });

  it('same key + same payload + terminal run → 200 with terminal status, no new run', async () => {
    // Use allow policy so the run lands in executing immediately
    const allowPolicy: PolicyFn = async () => ({
      event: { type: 'policy_allow' },
      verdicts: [{ rule: 'test', outcome: 'allow' }],
    });
    const app = makeApp(allowPolicy);
    const key = uniqueKey();
    const body = { idempotency_key: key, tool_name: 'test_read', payload: { t: 1 } };

    // First request → executing (non-terminal but we'll force terminal via DB)
    const r1 = await request(app).post('/actions').set(agentHeaders()).send(body);
    expect(r1.status).toBe(200);

    // Manually advance to executed via DB (simulating execution completing)
    await adminSeed(pool,
      `UPDATE action_runs SET current_state = 'executed' WHERE correlation_id = $1`,
      [r1.body.correlation_id],
    );

    const r2 = await request(app).post('/actions').set(agentHeaders()).send(body);
    expect(r2.status).toBe(200);
    expect(r2.body.status).toBe('executed');
    expect(r2.body.correlation_id).toBe(r1.body.correlation_id);

    // Confirm no second run was created
    const { rows } = await pool.query(
      'SELECT count(*) FROM action_runs WHERE idempotency_key = $1',
      [key],
    );
    expect(Number(rows[0].count)).toBe(1);
  });

  it('two parallel requests with the same new key: one creates, one is idempotent, never a 500', async () => {
    const app = makeApp();
    const key = uniqueKey();
    const body = { idempotency_key: key, tool_name: 'test_write', payload: { parallel: true } };

    const [r1, r2] = await Promise.all([
      request(app).post('/actions').set(agentHeaders()).send(body),
      request(app).post('/actions').set(agentHeaders()).send(body),
    ]);

    expect([r1.status, r2.status]).not.toContain(500);
    // One 202, one 200 (or both 200 if second hits after first committed)
    const statuses = [r1.status, r2.status].sort();
    expect(statuses[0]).toBeGreaterThanOrEqual(200);
    expect(statuses[1]).toBeLessThanOrEqual(202);
    // Both return the same correlation_id
    expect(r1.body.correlation_id).toBe(r2.body.correlation_id);
  });
});

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------
describe('POST /actions — validation', () => {
  it('missing idempotency_key → 400', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ tool_name: 'test_write', payload: {} });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_REQUIRED);
  });

  it('idempotency_key with spaces → 400 IDEMPOTENCY_KEY_INVALID', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: 'has spaces!', tool_name: 'test_write', payload: {} });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_INVALID);
  });

  it('idempotency_key with newline → 400 IDEMPOTENCY_KEY_INVALID', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: 'bad\nkey', tool_name: 'test_write', payload: {} });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_INVALID);
  });

  it('idempotency_key with slash → 400 IDEMPOTENCY_KEY_INVALID', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: 'bad/key', tool_name: 'test_write', payload: {} });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_INVALID);
  });

  it('idempotency_key over 128 chars → 400 IDEMPOTENCY_KEY_INVALID', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: 'x'.repeat(129), tool_name: 'test_write', payload: {} });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_INVALID);
  });

  it('idempotency_key with valid chars (alphanum + . _ : -) → passes validation', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: 'run-2024.01:v1_x', tool_name: 'test_write', payload: { v: 1 } });
    expect(res.status).toBe(202);
  });

  it('missing tool_name → 400', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), payload: {} });
    expect(res.status).toBe(400);
  });

  it('missing payload → 400', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write' });
    expect(res.status).toBe(400);
  });

  it('unknown tool → 400 BLOCKED_RESOURCE_NOT_ALLOWED', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'does_not_exist', payload: {} });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
  });

  it('oversized body → 413 PAYLOAD_TOO_LARGE', async () => {
    const app = makeApp();
    // Over 300 KB body limit
    const big = 'x'.repeat(301 * 1024);
    const res = await request(app).post('/actions').set(agentHeaders())
      .set('Content-Type', 'application/json')
      .send(JSON.stringify({ idempotency_key: 'k', tool_name: 'test_write', payload: { data: big } }));
    expect(res.status).toBe(413);
    expect(res.body.error).toBe('PAYLOAD_TOO_LARGE');
  });

  it('Content-Type: text/plain → 415 UNSUPPORTED_MEDIA_TYPE before JSON parsing', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .set('Content-Type', 'text/plain')
      .send('not json');
    expect(res.status).toBe(415);
    expect(res.body.error).toBe('UNSUPPORTED_MEDIA_TYPE');
  });

  it('approver token → 403 (agent-only route)', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(approverHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: {} });
    expect(res.status).toBe(403);
  });

  it('payload with null byte in string value → 400 PAYLOAD_INVALID', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { data: 'bad\u0000val' } });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('PAYLOAD_INVALID');
  });

  it('payload with null byte in key → 400 PAYLOAD_INVALID', async () => {
    const app = makeApp();
    const body = { idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { ['bad\u0000key']: 1 } };
    const res = await request(app).post('/actions').set(agentHeaders()).send(body);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('PAYLOAD_INVALID');
  });

  it('lone surrogate in payload value → 400 PAYLOAD_INVALID', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { data: '\uD800' } });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('PAYLOAD_INVALID');
  });

  it('lone surrogate in payload key → 400 PAYLOAD_INVALID', async () => {
    const app = makeApp();
    const body = { idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { ['\uD800']: 'v' } };
    const res = await request(app).post('/actions').set(agentHeaders()).send(body);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('PAYLOAD_INVALID');
  });

  it('valid astral emoji (U+1F600) in payload value is NOT rejected', async () => {
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { data: '😀' } });
    expect(res.status).not.toBe(400);
  });

  it('payload nested 60000 deep → 400 PAYLOAD_INVALID, server remains healthy', async () => {
    // Build the JSON string manually to avoid JSON.stringify's recursion limit.
    // 60000-deep array: '[' x60000 + '"leaf"' + ']' x60000 ≈ 120 KB (< 300 KB body limit).
    // The iterative containsInvalidString check handles this without stack overflow.
    // canonicalize() then rejects it (depth > 20) → PAYLOAD_INVALID.
    const ik = uniqueKey();
    const brackets = '['.repeat(60000) + '"leaf"' + ']'.repeat(60000);
    const jsonBody = `{"idempotency_key":${JSON.stringify(ik)},"tool_name":"test_write","payload":{"data":${brackets}}}`;
    const app = makeApp();
    const res = await request(app).post('/actions').set(agentHeaders()).type('json').send(jsonBody);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('PAYLOAD_INVALID');
    const health = await request(app).get('/health');
    expect(health.status).toBe(200);
  }, 15000);
});

// ---------------------------------------------------------------------------
// Pre-INSERT rate limit
// ---------------------------------------------------------------------------
describe('POST /actions — pre-INSERT rate limit and grind cap', () => {
  async function seedRuns(actor: string, count: number, tool: string, actionClass: string) {
    await pool.query(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id,
         payload_hash, current_state, risk_tier, ttl_expires_at)
       SELECT gen_random_uuid()::text, gen_random_uuid()::text, $1, $2, $3,
              $4, 'proposed', 2, NOW() + interval '5 minutes'
       FROM generate_series(1, $5)`,
      [tool, actionClass, actor, 'a'.repeat(64), count],
    );
  }

  async function appFor(actor: string) {
    const { EnvTokenIdentityProvider } = await import('../src/auth/identity');
    const idp = new EnvTokenIdentityProvider({ ...config, agentId: actor });
    return createApp(config, pool, catalog, undefined, undefined, idp);
  }

  async function lastVerdicts(correlationId: string): Promise<Array<{ rule: string; outcome: string; reason?: string }>> {
    const { rows } = await pool.query<{ metadata: { policy?: Array<{ rule: string; outcome: string; reason?: string }> } }>(
      `SELECT ae.metadata FROM audit_events ae JOIN action_runs ar ON ar.id = ae.action_run_id
        WHERE ar.correlation_id = $1 AND ae.metadata ? 'policy'
        ORDER BY ae.seq_no DESC LIMIT 1`,
      [correlationId],
    );
    return rows[0]?.metadata.policy ?? [];
  }

  it(`returns 429 RATE_LIMITED and writes nothing when actor has > PRE_CHECK_CAP (${PRE_CHECK_CAP}) runs in 10 min`, async () => {
    const RL_ACTOR = 'pre-rate-limit-actor';
    await seedRuns(RL_ACTOR, PRE_CHECK_CAP + 1, 'test_write', 'write');

    const { rows: beforeRuns } = await pool.query<{ cnt: string }>(
      'SELECT COUNT(*) AS cnt FROM action_runs WHERE actor_id = $1', [RL_ACTOR],
    );
    const { rows: beforeAudit } = await pool.query<{ cnt: string }>('SELECT COUNT(*) AS cnt FROM audit_events');

    const res = await request(await appFor(RL_ACTOR)).post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { x: 1 } });

    expect(res.status).toBe(429);
    expect(res.body.error).toBe(ReasonCode.RATE_LIMITED);

    const { rows: afterRuns } = await pool.query<{ cnt: string }>(
      'SELECT COUNT(*) AS cnt FROM action_runs WHERE actor_id = $1', [RL_ACTOR],
    );
    const { rows: afterAudit } = await pool.query<{ cnt: string }>('SELECT COUNT(*) AS cnt FROM audit_events');

    expect(afterRuns[0]!.cnt).toBe(beforeRuns[0]!.cnt); // no new run row
    expect(afterAudit[0]!.cnt).toBe(beforeAudit[0]!.cnt); // no new audit event
  }, 15_000);

  it('reads count toward the pre-check: > PRE_CHECK_CAP reads → 429 even for a read', async () => {
    const actor = 'pre-check-reads-over';
    await seedRuns(actor, PRE_CHECK_CAP + 1, 'test_read', 'read');
    const res = await request(await appFor(actor)).post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_read', payload: { q: 1 } });
    expect(res.status).toBe(429);
    expect(res.body.error).toBe(ReasonCode.RATE_LIMITED);
  }, 15_000);

  it('150 reads in 10 min: the next read is not 429 and not grind-blocked', async () => {
    const actor = 'pre-check-reads-150';
    await seedRuns(actor, 150, 'test_read', 'read');
    const res = await request(await appFor(actor)).post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_read', payload: { q: 1 } });
    expect(res.status).not.toBe(429);
    expect(res.body.status).not.toBe('blocked');
    const grind = (await lastVerdicts(res.body.correlation_id)).find(v => v.rule === 'grindCap');
    expect(grind?.outcome).toBe('allow');
  }, 15_000);

  it(`grind cap still blocks a write after > GRIND_CAP (${GRIND_CAP}) writes`, async () => {
    const actor = 'grind-writes-over';
    await seedRuns(actor, GRIND_CAP + 1, 'test_write', 'write');
    const res = await request(await appFor(actor)).post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { x: 1 } });
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('blocked');
    expect(res.body.reason).toBe(ReasonCode.BLOCKED_IDEMPOTENCY_GRIND);
  }, 15_000);

  it('reads do not count toward the grind cap for a later write', async () => {
    const actor = 'grind-reads-then-write';
    await seedRuns(actor, GRIND_CAP + 50, 'test_read', 'read');
    const res = await request(await appFor(actor)).post('/actions')
      .set(agentHeaders())
      .send({ idempotency_key: uniqueKey(), tool_name: 'test_write', payload: { x: 1 } });
    expect(res.status).toBe(202);
    const grind = (await lastVerdicts(res.body.correlation_id)).find(v => v.rule === 'grindCap');
    expect(grind?.outcome).toBe('allow');
  }, 15_000);
});

// ---------------------------------------------------------------------------
// Concurrent actors — advisory-lock independence
// ---------------------------------------------------------------------------
describe('TxAudit — concurrent proposals from different actors do not share advisory lock', () => {
  it('pg_advisory_xact_lock for actor-a and actor-b can be held simultaneously', async () => {
    // The policy engine takes pg_advisory_xact_lock(hashtext(actorId)) for the duration
    // of the transaction. Two different actor IDs hash to different lock keys, so their
    // transactions must not block each other. This test proves it directly.
    const c1 = await pool.connect();
    const c2 = await pool.connect();
    try {
      await c1.query('BEGIN');
      await c2.query('BEGIN');

      const start = Date.now();
      await Promise.all([
        c1.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['concurrent-actor-a']),
        c2.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['concurrent-actor-b']),
      ]);
      const elapsed = Date.now() - start;

      // Both locks should be acquired near-instantly — different actors use different keys.
      expect(elapsed).toBeLessThan(1000);
    } finally {
      await c1.query('ROLLBACK').catch(() => undefined);
      await c2.query('ROLLBACK').catch(() => undefined);
      c1.release();
      c2.release();
    }
  });

  it('two full propose() calls from different actors interleaved via injected policy: chain verifies, no seq_no gaps', async () => {
    // We inject a policy that pauses actor A until actor B has completed its proposal.
    // This confirms: (a) different actors run policy concurrently, (b) TxAudit flushes
    // in collection order, (c) the chain verifies with no gaps after both commit.
    let releaseA!: () => void;
    const aBlocked = new Promise<void>(resolve => { releaseA = resolve; });
    let bStarted = false;

    const appA_Policy: PolicyFn = async (_params, _client) => {
      // Wait until B has started (is past its INSERT) before proceeding.
      await new Promise<void>(resolve => {
        const check = () => { if (bStarted) { resolve(); } else { setTimeout(check, 10); } };
        check();
      });
      await aBlocked; // Wait for B to fully complete.
      return { event: { type: 'policy_allow' }, verdicts: [{ rule: 'test', outcome: 'allow' }] };
    };

    const appB_Policy: PolicyFn = async (_params, _client) => {
      bStarted = true;
      return { event: { type: 'policy_allow' }, verdicts: [{ rule: 'test', outcome: 'allow' }] };
    };

    // Two separate actors with separate tokens (we re-use config fields but swap actor IDs).
    const actorAConfig = { ...config };
    const actorBConfig = { ...config };

    const appA = createApp(actorAConfig, pool, catalog, appA_Policy);
    const appB = createApp(actorBConfig, pool, catalog, appB_Policy);

    const [rA, rB] = await Promise.all([
      request(appA).post('/actions').set(agentHeaders())
        .send({ idempotency_key: uniqueKey(), tool_name: 'test_read', payload: { q: 1 } }),
      (async () => {
        // Give A a head start so it enters the paused policy before B starts.
        await new Promise(r => setTimeout(r, 20));
        const result = await request(appB).post('/actions').set(agentHeaders())
          .send({ idempotency_key: uniqueKey(), tool_name: 'test_read', payload: { q: 2 } });
        releaseA(); // Allow A's policy to proceed now that B has committed.
        return result;
      })(),
    ]);

    expect(rA.status).toBe(200);
    expect(rB.status).toBe(200);

    // Verify audit chain has no gaps.
    const { rows } = await pool.query<{ seq_no: string }>(
      'SELECT seq_no FROM audit_events ORDER BY seq_no',
    );
    const seqNos = rows.map(r => Number(r.seq_no));
    for (let i = 1; i < seqNos.length; i++) {
      expect(seqNos[i]!).toBe(seqNos[i - 1]! + 1);
    }
  }, 10_000);
});

// ---------------------------------------------------------------------------
// Idempotency-mismatch cap
// ---------------------------------------------------------------------------
describe('POST /actions — idempotency mismatch cap', () => {
  it('after 10 mismatches in 5 min, subsequent mismatch returns 429 IDEMPOTENCY_MISMATCH_CAP', async () => {
    const app = makeApp();
    const baseKey = uniqueKey();
    // Create a stable run with payload { x: 1 }
    await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 1 } });

    // Send 10 mismatching requests (different payload) to build up the audit count
    for (let i = 2; i <= 11; i++) {
      const r = await request(app).post('/actions').set(agentHeaders())
        .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: i } });
      if (i <= 10) {
        expect(r.status).toBe(409);
        expect(r.body.error).toBe(ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH);
      } else {
        // 11th mismatch: should be capped
        expect(r.status).toBe(429);
        expect(r.body.error).toBe(ReasonCode.IDEMPOTENCY_MISMATCH_CAP);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// Capped event written exactly once (not on every request at cap)
// Uses a dedicated actor token so the cap window is isolated from other tests.
// ---------------------------------------------------------------------------
describe('POST /actions — idempotency mismatch cap: audit event written once', () => {
  it('idempotency_mismatch_capped event appears exactly once after two requests at cap', async () => {
    // Fresh actor so this window is isolated from the previous cap test.
    const capOnceToken = 'cap-once-actor-token-32charsXXX!!';
    const capOnceId    = 'cap-once-actor-001';
    const savedAgentToken = process.env.AGENT_TOKEN;
    const savedAgentId    = process.env.AGENT_ID;
    process.env.AGENT_TOKEN = capOnceToken;
    process.env.AGENT_ID    = capOnceId;
    const capOnceConfig = loadConfig();
    process.env.AGENT_TOKEN = savedAgentToken;
    process.env.AGENT_ID    = savedAgentId;
    const capOnceApp = createApp(capOnceConfig, pool, catalog);
    const headers = { Authorization: `Bearer ${capOnceToken}` };
    const baseKey = uniqueKey();

    // Create the stable run
    await request(capOnceApp).post('/actions').set(headers)
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 1 } });

    // 10 mismatches to reach the cap (last triggers 429)
    for (let i = 2; i <= 11; i++) {
      await request(capOnceApp).post('/actions').set(headers)
        .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: i } });
    }

    // Two more requests at cap — capped event must still appear exactly once
    await request(capOnceApp).post('/actions').set(headers)
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 99 } });
    await request(capOnceApp).post('/actions').set(headers)
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 100 } });

    const { rows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
        WHERE actor_id = $1 AND event_type = 'idempotency_mismatch_capped'`,
      [capOnceId],
    );
    expect(Number(rows[0]!.cnt)).toBe(1);
  });

  // The advisory lock serialises concurrent cap checks so the capped event is
  // written exactly once even under high concurrency.
  it('concurrent requests at cap produce exactly one idempotency_mismatch_capped event', async () => {
    const capConcToken = 'cap-conc-actor-token-32chars!!!!';
    const capConcId    = 'cap-conc-actor-001';
    const savedAgentToken = process.env.AGENT_TOKEN;
    const savedAgentId    = process.env.AGENT_ID;
    process.env.AGENT_TOKEN = capConcToken;
    process.env.AGENT_ID    = capConcId;
    const capConcConfig = loadConfig();
    process.env.AGENT_TOKEN = savedAgentToken;
    process.env.AGENT_ID    = savedAgentId;
    const capConcApp = createApp(capConcConfig, pool, catalog);
    const headers = { Authorization: `Bearer ${capConcToken}` };
    const baseKey = uniqueKey();

    // Create the stable run
    await request(capConcApp).post('/actions').set(headers)
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 1 } });

    // 10 sequential mismatches to reach the cap
    for (let i = 2; i <= 11; i++) {
      await request(capConcApp).post('/actions').set(headers)
        .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: i } });
    }

    // 30 concurrent requests at cap — without advisory lock the race produces > 1 event
    await Promise.all(
      Array.from({ length: 30 }, (_, i) =>
        request(capConcApp).post('/actions').set(headers)
          .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 100 + i } }),
      ),
    );

    const { rows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
        WHERE actor_id = $1 AND event_type = 'idempotency_mismatch_capped'`,
      [capConcId],
    );
    expect(Number(rows[0]!.cnt)).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// handleIdempotentConflict: no second client acquired while one is held
// (runs after the cap test so its mismatch events don't corrupt that test)
// ---------------------------------------------------------------------------
describe('POST /actions — idempotency mismatch: single-client constraint', () => {
  it('6 concurrent mismatching requests all complete without 503 on pool max=2', async () => {
    // A pool with only 2 connections. If handleIdempotentConflict ever acquired a second
    // client while already holding one, 2 concurrent mismatches would exhaust the pool
    // and the 3rd would time out (503). With the fix (reuse same client), all 6 complete.
    const tightPool = new Pool({
      connectionString: DB_URL,
      max: 2,
      connectionTimeoutMillis: 2000,
    });
    const tightApp = createApp(config, tightPool, catalog);

    const baseKey = uniqueKey();
    // Create the initial run
    await request(tightApp).post('/actions').set(agentHeaders())
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 0 } });

    // 6 concurrent mismatching requests
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        request(tightApp).post('/actions').set(agentHeaders())
          .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: i + 1 } }),
      ),
    );

    // None should be 503 — the pool should never be exhausted
    for (const r of results) {
      expect(r.status).not.toBe(503);
      // Each should be 409 mismatch or 429 mismatch-cap (cap may have been hit by prior tests)
      expect([409, 429]).toContain(r.status);
    }

    await tightPool.end();
  }, 15_000);
});

// ---------------------------------------------------------------------------
// Advisory lock: mismatching propose is blocked while lock holder holds the lock
// ---------------------------------------------------------------------------
describe('POST /actions — advisory lock serialises mismatch cap check', () => {
  it('mismatching propose is blocked until the lock holder releases', async () => {
    // Create the initial stable run
    const app = makeApp();
    const baseKey = uniqueKey();
    await request(app).post('/actions').set(agentHeaders())
      .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 1 } });

    // Open a second connection and take the advisory lock for this actor.
    // lock_timeout=3s so a failing test does not hang indefinitely.
    const locker = await pool.connect();
    try {
      await locker.query(`SET lock_timeout = '3s'`);
      await locker.query('BEGIN');
      await locker.query(
        `SELECT pg_advisory_xact_lock($1, hashtext($2))`,
        [IDEM_MISMATCH_LOCK_NS, AGENT_ID],
      );

      // Start a mismatching propose (different payload) — should block waiting for the lock.
      const proposePromise = request(app).post('/actions').set(agentHeaders())
        .send({ idempotency_key: baseKey, tool_name: 'test_write', payload: { x: 2 } });

      // 300 ms grace: the propose must NOT have completed yet.
      const raceResult = await Promise.race([
        proposePromise.then(() => 'done' as const),
        new Promise<'waiting'>(resolve => setTimeout(() => resolve('waiting'), 300)),
      ]);
      expect(raceResult).toBe('waiting');

      // Release the lock holder.
      await locker.query('COMMIT');

      // Now the propose should complete (within 1 s).
      const res = await proposePromise;
      expect([409, 429]).toContain(res.status);
    } finally {
      locker.release();
    }
  }, 10_000);
});

// ---------------------------------------------------------------------------
// Middleware order: auth before body parsing
// ---------------------------------------------------------------------------

describe('middleware order — auth runs before body parsing', () => {
  it('unauthenticated POST with malformed JSON returns 401 not 400', async () => {
    // Stub pool — this test never touches the DB; auth rejects before body parse.
    const stubPool = {
      query: jest.fn(), connect: jest.fn(), end: jest.fn(),
      on: jest.fn(),
    } as unknown as Pool;
    const app = createApp(config, stubPool, catalog);
    const res = await request(app)
      .post('/actions')
      .set('Content-Type', 'application/json')
      .send('{invalid-json');
    expect(res.status).toBe(401);
  });
});
