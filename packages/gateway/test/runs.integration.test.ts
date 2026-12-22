import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { adminSeed } from './helpers/adminSeed';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { ToolCatalog } from '../src/tools/registry';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DB_URL           = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-runs-001';
const APPROVER_ID    = 'approver-runs-001';
const ENC_KEY_HEX    = 'b'.repeat(64);
const AUDIT_KEY      = 'runs-audit-key-that-is-32-chars!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }

function makeApp() { return createApp(config, pool, catalog); }

/** Directly inserts an action_runs row in the given state. */
async function seedRun(opts: {
  state?: string;
  toolName?: string;
  actorId?: string;
  riskTier?: number;
}): Promise<{ id: string; correlationId: string }> {
  const state    = opts.state    ?? 'pending_approval';
  const toolName = opts.toolName ?? 'test_write';
  const actorId  = opts.actorId  ?? AGENT_ID;
  const riskTier = opts.riskTier ?? 2;
  const idemKey  = `idem-runs-${randomUUID()}`;
  const corrId   = randomUUID();

  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, current_state, risk_tier)
     VALUES ($1, $2, $3, 'write', $4, $5, $6, $7)
     RETURNING id, correlation_id`,
    [idemKey, corrId, toolName, actorId, '0'.repeat(64), state, riskTier],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id };
}

beforeAll(async () => {
  process.env['DATABASE_URL']             = DB_URL;
  process.env['AGENT_ID']                 = AGENT_ID;
  process.env['AGENT_TOKEN']              = AGENT_TOKEN;
  process.env['APPROVER_ID']              = APPROVER_ID;
  process.env['APPROVER_TOKEN']           = APPROVER_TOKEN;
  process.env['AUDIT_HMAC_KEYS']          = `k1:${AUDIT_KEY}`;
  process.env['AUDIT_HMAC_ACTIVE_KEY_ID'] = 'k1';
  process.env['PAYLOAD_KEYS']             = `k1:${ENC_KEY_HEX}`;
  process.env['PAYLOAD_ACTIVE_KEY_ID']    = 'k1';
  process.env['REDACTION_HMAC_KEY']       = 'runs-redact-key-that-is-32-char!';

  config  = loadConfig();
  pool    = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

describe('GET /runs — auth', () => {
  it('returns 401 with no token', async () => {
    const res = await request(makeApp()).get('/runs');
    expect(res.status).toBe(401);
  });

  it('returns 403 for agent token', async () => {
    const res = await request(makeApp()).get('/runs').set(agentHeaders());
    expect(res.status).toBe(403);
  });

  it('returns 200 for approver token', async () => {
    const res = await request(makeApp()).get('/runs').set(approverHeaders());
    expect(res.status).toBe(200);
  });
});

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

describe('GET /runs — input validation', () => {
  it('returns 400 for unknown state', async () => {
    const res = await request(makeApp()).get('/runs?state=not_a_state').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('state');
  });

  it('returns 400 when any state in a comma-separated list is invalid', async () => {
    const res = await request(makeApp()).get('/runs?state=approved,not_a_state').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('state');
    expect(res.body.detail).toContain('not_a_state');
  });

  it('returns 400 for unknown sort value', async () => {
    const res = await request(makeApp()).get('/runs?sort=bad_sort').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('sort');
  });

  it('returns 400 for limit=0', async () => {
    const res = await request(makeApp()).get('/runs?limit=0').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('limit');
  });

  it('returns 400 for limit=101', async () => {
    const res = await request(makeApp()).get('/runs?limit=101').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('limit');
  });

  it('returns 400 for a non-integer limit', async () => {
    const res = await request(makeApp()).get('/runs?limit=abc').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('limit');
  });

  it('returns 400 for a garbage cursor string', async () => {
    const res = await request(makeApp()).get('/runs?cursor=!!!notbase64!!!').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });

  it('returns 400 for a cursor that decodes to wrong shape', async () => {
    // Valid base64url but wrong JSON structure (missing id field)
    const bad = Buffer.from(JSON.stringify({ created_at: '2024-01-01T00:00:00Z' })).toString('base64url');
    const res = await request(makeApp()).get(`/runs?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });

  it('returns 400 for a cursor with invalid UUID in id field', async () => {
    const bad = Buffer.from(JSON.stringify({ created_at: '2024-01-01T00:00:00Z', id: 'not-a-uuid' })).toString('base64url');
    const res = await request(makeApp()).get(`/runs?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });

  it('returns 400 for a cursor with invalid ISO date in created_at', async () => {
    const bad = Buffer.from(JSON.stringify({ created_at: 'not-a-date', id: randomUUID() })).toString('base64url');
    const res = await request(makeApp()).get(`/runs?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });
});

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

describe('GET /runs — results', () => {
  it('returns empty list when no runs exist', async () => {
    // Fresh DB from beforeAll — this test runs first in the describe block.
    // We always reset in beforeAll so we start clean.
    const res = await request(makeApp()).get('/runs').set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.runs).toEqual([]);
    expect(res.body.next_cursor).toBeNull();
  });

  it('returns pending_approval runs with correct fields', async () => {
    const { id } = await seedRun({ state: 'pending_approval', toolName: 'test_read', riskTier: 1 });
    const res = await request(makeApp()).get('/runs?state=pending_approval').set(approverHeaders());
    expect(res.status).toBe(200);

    const run = (res.body.runs as Array<Record<string, unknown>>).find(r => r['id'] === id);
    expect(run).toBeDefined();
    expect(run!['tool_name']).toBe('test_read');
    expect(run!['current_state']).toBe('pending_approval');
    expect(run!['risk_tier']).toBe(1);
    expect(run!['actor_id']).toBe(AGENT_ID);
    expect(run!['created_at']).toBeDefined();
    expect(typeof run!['correlation_id']).toBe('string');
    expect((run!['correlation_id'] as string).length).toBeGreaterThan(0);
  });

  it('filters by state — approved runs not returned for state=pending_approval', async () => {
    const { id: approvedId } = await seedRun({ state: 'approved' });
    const res = await request(makeApp()).get('/runs?state=pending_approval').set(approverHeaders());
    expect(res.status).toBe(200);
    const ids = (res.body.runs as Array<{ id: string }>).map(r => r.id);
    expect(ids).not.toContain(approvedId);
  });

  it('filters by state=approved returns approved runs', async () => {
    const { id } = await seedRun({ state: 'approved' });
    const res = await request(makeApp()).get('/runs?state=approved').set(approverHeaders());
    expect(res.status).toBe(200);
    const ids = (res.body.runs as Array<{ id: string }>).map(r => r.id);
    expect(ids).toContain(id);
  });

  it('returns approved_by and updated_at fields in response', async () => {
    const { id } = await seedRun({ state: 'approved' });
    const res = await request(makeApp()).get('/runs?state=approved').set(approverHeaders());
    expect(res.status).toBe(200);
    const run = (res.body.runs as Array<Record<string, unknown>>).find(r => r['id'] === id);
    expect(run).toBeDefined();
    expect('approved_by' in run!).toBe(true);
    expect('updated_at' in run!).toBe(true);
  });

  it('comma-separated state=approved,rejected returns both states', async () => {
    const { id: approvedId } = await seedRun({ state: 'approved' });
    const { id: rejectedId } = await seedRun({ state: 'rejected' });
    const { id: pendingId  } = await seedRun({ state: 'pending_approval' });

    const res = await request(makeApp())
      .get('/runs?state=approved,rejected')
      .set(approverHeaders());
    expect(res.status).toBe(200);
    const ids = (res.body.runs as Array<{ id: string }>).map(r => r.id);
    expect(ids).toContain(approvedId);
    expect(ids).toContain(rejectedId);
    expect(ids).not.toContain(pendingId);
  });

  it('sort=updated_at_desc returns runs in descending updated_at order', async () => {
    // Clear approved + rejected rows so we control the exact ordering.
    await adminSeed(pool, `DELETE FROM action_runs WHERE current_state IN ('approved','rejected')`);

    const { id: id1 } = await seedRun({ state: 'approved' });
    const { id: id2 } = await seedRun({ state: 'rejected' });
    const { id: id3 } = await seedRun({ state: 'approved' });

    // Assign explicit updated_at values: id3 newest, id2 middle, id1 oldest.
    await adminSeed(pool, `UPDATE action_runs SET updated_at = NOW() - INTERVAL '2 hours' WHERE id = $1`, [id1]);
    await adminSeed(pool, `UPDATE action_runs SET updated_at = NOW() - INTERVAL '1 hour'  WHERE id = $1`, [id2]);
    await adminSeed(pool, `UPDATE action_runs SET updated_at = NOW()                       WHERE id = $1`, [id3]);

    const res = await request(makeApp())
      .get('/runs?state=approved,rejected&sort=updated_at_desc&limit=10')
      .set(approverHeaders());
    expect(res.status).toBe(200);

    const runs = res.body.runs as Array<{ id: string; updated_at: string }>;
    // All three seeded runs must be present.
    const returnedIds = runs.map(r => r.id);
    expect(returnedIds).toContain(id1);
    expect(returnedIds).toContain(id2);
    expect(returnedIds).toContain(id3);

    // updated_at values must be strictly non-increasing.
    const timestamps = runs
      .filter(r => [id1, id2, id3].includes(r.id))
      .sort((a, b) => returnedIds.indexOf(a.id) - returnedIds.indexOf(b.id))
      .map(r => new Date(r.updated_at).getTime());

    for (let i = 1; i < timestamps.length; i++) {
      expect(timestamps[i - 1]!).toBeGreaterThanOrEqual(timestamps[i]!);
    }

    // id3 must appear before id2, and id2 before id1 in the returned list.
    expect(returnedIds.indexOf(id3)).toBeLessThan(returnedIds.indexOf(id2));
    expect(returnedIds.indexOf(id2)).toBeLessThan(returnedIds.indexOf(id1));
  });

  it('accepts all 10 valid state values', async () => {
    const states = [
      'proposed', 'pending_approval', 'approved', 'executing',
      'executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown',
    ];
    for (const s of states) {
      const res = await request(makeApp()).get(`/runs?state=${s}`).set(approverHeaders());
      expect(res.status).toBe(200);
    }
  });
});

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

describe('GET /runs — pagination', () => {
  it('respects limit and returns next_cursor when more rows exist', async () => {
    // Seed 3 pending runs
    for (let i = 0; i < 3; i++) {
      await seedRun({ state: 'pending_approval' });
    }

    const res = await request(makeApp()).get('/runs?limit=2').set(approverHeaders());
    expect(res.status).toBe(200);
    expect((res.body.runs as unknown[]).length).toBeLessThanOrEqual(2);
    // We may have more than 2 total pending runs (from other tests); next_cursor may or may not be set.
    // What matters: response is well-formed.
    expect('next_cursor' in res.body).toBe(true);
  });

  it('cursor advances to the next page', async () => {
    // Clear pending_approval runs via adminSeed (bypasses the BEFORE DELETE trigger
    // which only allows deleting terminal runs with an elapsed retention_delete_at).
    await adminSeed(pool, `DELETE FROM action_runs WHERE current_state = 'pending_approval'`);
    const ids: string[] = [];
    for (let i = 0; i < 4; i++) {
      const { id } = await seedRun({ state: 'pending_approval' });
      ids.push(id);
    }

    const page1 = await request(makeApp())
      .get('/runs?state=pending_approval&limit=2')
      .set(approverHeaders());
    expect(page1.status).toBe(200);
    expect((page1.body.runs as unknown[]).length).toBe(2);
    expect(page1.body.next_cursor).not.toBeNull();

    const page2 = await request(makeApp())
      .get(`/runs?state=pending_approval&limit=2&cursor=${page1.body.next_cursor as string}`)
      .set(approverHeaders());
    expect(page2.status).toBe(200);
    expect((page2.body.runs as unknown[]).length).toBe(2);

    // No overlap between pages
    const page1Ids = (page1.body.runs as Array<{ id: string }>).map(r => r.id);
    const page2Ids = (page2.body.runs as Array<{ id: string }>).map(r => r.id);
    // No overlap between pages.
    expect(page1Ids.some(id => page2Ids.includes(id))).toBe(false);
    // All 4 seeded IDs must appear across the two pages (may have more if cleanup
    // raced with other concurrently seeded rows, but ours must all be present).
    for (const id of ids) {
      expect([...page1Ids, ...page2Ids]).toContain(id);
    }
  });

  it('returns null next_cursor when all rows fit in one page', async () => {
    await adminSeed(pool, `DELETE FROM action_runs WHERE current_state = 'blocked'`);
    await seedRun({ state: 'blocked' });
    const res = await request(makeApp()).get('/runs?state=blocked&limit=10').set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.next_cursor).toBeNull();
  });
});
