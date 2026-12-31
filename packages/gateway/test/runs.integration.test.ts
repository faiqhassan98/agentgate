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
import { applyEvent, type RepoConfig } from '../src/state-machine/repository';
import { bindingHash } from '../src/audit/canonical';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun as seedGenuineRun } from './helpers/seedRuns';
import type { State } from '../src/state-machine/machine';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DB_URL           = testDatabaseUrl();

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
  // Through the state machine, with genuine audit events (migration 026: a run can only be
  // inserted as a fresh proposal).
  const r = await seedGenuineRun(pool, config, {
    state: (opts.state ?? 'pending_approval') as State,
    toolName: opts.toolName ?? 'test_write', actionClass: 'write', riskTier: opts.riskTier ?? 2,
    actorId: opts.actorId ?? AGENT_ID, idempotencyKey: `idem-runs-${randomUUID()}`, approvedBy: APPROVER_ID,
    payloadHash: '0'.repeat(64), noCiphertext: true,
    // Events dated outside the escalation-cap window, so seeded escalations don't block
    // the proposals the tests make through POST /actions.
    clock: { now: () => new Date(Date.now() - 10 * 60_000) },
  });
  return { id: r.id, correlationId: r.correlationId };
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
// include_unverified over several states: one index range per state, merged
// ---------------------------------------------------------------------------

describe('GET /runs — include_unverified over several states, page by page', () => {
  const STATES = ['pending_approval', 'approved', 'rejected', 'blocked'];

  beforeAll(async () => {
    await adminSeed(pool, `DELETE FROM action_runs WHERE current_state = ANY($1::text[])`, [STATES]);
    // Five runs in each state. Times: seven equal ones across the states, a second group of
    // six, and the rest a microsecond apart.
    const ids: string[] = [];
    for (let i = 0; i < 20; i++) ids.push((await seedRun({ state: STATES[i % 4]! })).id);
    const offset = (i: number) => (i < 7 ? 0 : i < 13 ? 5 : i);
    await adminSeed(pool,
      `UPDATE action_runs r SET created_at = t.at, updated_at = t.at
         FROM (SELECT id, timestamptz '2026-01-02 03:04:05.123456+00' + us * interval '1 microsecond' AS at
                 FROM unnest($1::uuid[], $2::int[]) AS x(id, us)) t WHERE r.id = t.id`,
      [ids, ids.map((_, i) => offset(i))]);
  });

  async function pages(query: string, limit: number): Promise<string[]> {
    const app = makeApp();
    const got: string[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < 60; page++) {
      const res = await request(app)
        .get(`/runs?${query}&include_unverified=true&limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`).set(approverHeaders());
      expect(res.status).toBe(200);
      const runs = res.body.runs as Array<{ id: string }>;
      got.push(...runs.map(r => r.id));
      cursor = res.body.next_cursor as string | null;
      if (cursor === null) return got;
      expect(runs).toHaveLength(limit);
    }
    throw new Error('the pages never ended');
  }

  it.each([['created_at_asc', 'created_at ASC, id ASC'], ['updated_at_desc', 'updated_at DESC, id DESC']])(
    '%s: every row exactly once, in order, whatever the page size (equal times fall across page ends)', async (sort, order) => {
      const { rows } = await pool.query<{ id: string }>(`SELECT id FROM action_runs WHERE current_state = ANY($1::text[]) ORDER BY ${order}`, [STATES]);
      const all = rows.map(r => r.id);
      expect(all).toHaveLength(20);
      for (const limit of [1, 2, 3, 4, 7, 19, 20, 21]) expect(await pages(`state=${STATES.join(',')}&sort=${sort}`, limit)).toEqual(all);
    });

  it('a state named twice, and states in another order, change nothing', async () => {
    const all = await pages(`state=${STATES.join(',')}`, 3);
    expect(new Set(all).size).toBe(20);
    expect(await pages(`state=blocked,approved,blocked,rejected,pending_approval,approved`, 3)).toEqual(all);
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

// ---------------------------------------------------------------------------
// target: built from the redacted payload on the run's `proposed` event
// ---------------------------------------------------------------------------

describe('GET /runs — target', () => {
  const ghSchema = {
    type: 'object',
    additionalProperties: false,
    maxProperties: 3,
    properties: {
      owner: { type: 'string', maxLength: 64 },
      repo:  { type: 'string', maxLength: 64 },
      title: { type: 'string', maxLength: 64 },
    },
  };
  const ALLOW = ['acme/widgets', 'jane.doe@example.com/widgets'];

  beforeAll(() => {
    catalog.register('runs_gh_write', {
      actionClass: 'write', riskTier: 2, schema: ghSchema,
      resourceKey: '{owner}/{repo}', resourceAllowlist: ALLOW,
      auditPlainFields: ['owner', 'repo'],
    });
    // repo is a resourceKey placeholder (so the redactor keeps it plain) but it
    // isn't in auditPlainFields, so the list must not show a target.
    catalog.register('runs_gh_partial', {
      actionClass: 'write', riskTier: 2, schema: ghSchema,
      resourceKey: '{owner}/{repo}', resourceAllowlist: ALLOW,
      auditPlainFields: ['owner'],
    });
  });

  async function propose(toolName: string, payload: Record<string, unknown>): Promise<string> {
    const res = await request(makeApp()).post('/actions').set(agentHeaders())
      .send({ idempotency_key: `idem-target-${randomUUID()}`, tool_name: toolName, payload });
    expect(res.status).toBe(202);
    expect(res.body.status).toBe('pending_approval');
    return res.body.correlation_id as string;
  }

  async function listed(correlationId: string): Promise<Record<string, unknown>> {
    const res = await request(makeApp()).get('/runs?state=pending_approval&limit=100').set(approverHeaders());
    expect(res.status).toBe(200);
    const run = (res.body.runs as Array<Record<string, unknown>>).find(r => r['correlation_id'] === correlationId);
    expect(run).toBeDefined();
    return run!;
  }

  it('returns owner/repo for a proposed run', async () => {
    const id = await propose('runs_gh_write', { owner: 'acme', repo: 'widgets', title: 'fix bug' });
    expect((await listed(id))['target']).toBe('acme/widgets');
  });

  it('null when a placeholder field is not in auditPlainFields', async () => {
    const id = await propose('runs_gh_partial', { owner: 'acme', repo: 'widgets' });
    expect((await listed(id))['target']).toBeNull();
  });

  it('null when the redactor tokenized the value (PII), and the plain value never appears', async () => {
    const id = await propose('runs_gh_write', { owner: 'jane.doe@example.com', repo: 'widgets' });
    const run = await listed(id);
    expect(run['target']).toBeNull();
    expect(JSON.stringify(run)).not.toContain('jane.doe');
  });

  it('null for a run with no proposed event', async () => {
    const { correlationId } = await seedRun({ state: 'pending_approval' });
    expect((await listed(correlationId))['target']).toBeNull();
  });

  it('does not decrypt or view details: no detail_viewed events, no payload in the response', async () => {
    const id = await propose('runs_gh_write', { owner: 'acme', repo: 'widgets', title: 'secret title' });
    const before = await pool.query(`SELECT count(*)::int AS n FROM audit_events WHERE event_type = 'detail_viewed'`);
    const run = await listed(id);
    const after = await pool.query(`SELECT count(*)::int AS n FROM audit_events WHERE event_type = 'detail_viewed'`);
    expect(after.rows[0].n).toBe(before.rows[0].n);
    expect(JSON.stringify(run)).not.toContain('secret title');
    expect(run).not.toHaveProperty('payload');
    expect(run).not.toHaveProperty('payload_redacted');
    expect(run).not.toHaveProperty('proposed_payload_redacted');
  });

  it('paging still works with the join: every pending run exactly once, oldest first', async () => {
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const url: string = `/runs?state=pending_approval&limit=2${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`;
      const res = await request(makeApp()).get(url).set(approverHeaders());
      expect(res.status).toBe(200);
      seen.push(...(res.body.runs as Array<{ id: string }>).map(r => r.id));
      cursor = res.body.next_cursor as string | null;
    } while (cursor);
    const { rows } = await pool.query<{ id: string }>(
      `SELECT id FROM action_runs WHERE current_state = 'pending_approval' ORDER BY created_at ASC, id ASC`,
    );
    expect(seen).toEqual(rows.map(r => r.id));
  });
});

// ---------------------------------------------------------------------------
// decided_by / decided_at
// ---------------------------------------------------------------------------

describe('GET /runs — decided_by and decided_at', () => {
  const repo = (): RepoConfig => ({ auditHmacKeys: config.auditHmacKeys, retentionDays: config.retentionDays });

  async function propose(): Promise<{ id: string; correlationId: string; hash: string }> {
    const res = await request(makeApp()).post('/actions').set(agentHeaders())
      .send({ idempotency_key: `idem-decided-${randomUUID()}`, tool_name: 'test_write', payload: { x: 1 } });
    expect(res.status).toBe(202);
    // The binding hash is the run's payload_hash (read here so no detail_viewed is written).
    const { rows } = await pool.query<{ id: string; payload_hash: string }>(
      'SELECT id, payload_hash FROM action_runs WHERE correlation_id = $1', [res.body.correlation_id]);
    return { id: rows[0]!.id, correlationId: res.body.correlation_id as string, hash: rows[0]!.payload_hash };
  }

  async function listed(correlationId: string, state: string): Promise<Record<string, unknown>> {
    const res = await request(makeApp()).get(`/runs?state=${state}&sort=updated_at_desc&limit=100`).set(approverHeaders());
    expect(res.status).toBe(200);
    const run = (res.body.runs as Array<Record<string, unknown>>).find(r => r['correlation_id'] === correlationId);
    expect(run).toBeDefined();
    return run!;
  }

  async function eventAt(runId: string, type: string): Promise<string> {
    const { rows } = await pool.query<{ created_at: Date }>(
      'SELECT created_at FROM audit_events WHERE action_run_id = $1 AND event_type = $2 ORDER BY seq_no DESC LIMIT 1', [runId, type]);
    return rows[0]!.created_at.toISOString();
  }

  it('approved: the approver and the approved event time', async () => {
    const r = await propose();
    const ok = await request(makeApp()).post(`/approval/${r.correlationId}/approve`).set(approverHeaders()).send({ binding_hash: r.hash });
    expect(ok.status).toBe(200);
    const run = await listed(r.correlationId, 'approved');
    expect(run['decided_by']).toBe(APPROVER_ID);
    expect(run['decided_at']).toBe(await eventAt(r.id, 'approved'));
  });

  it.each([
    ['executed', { type: 'execution_succeeded' }],
    ['failed', { type: 'execution_failed', error: 'boom' }],
  ] as const)('stays after the run moves on to %s, and decided_at is still the approval, not updated_at', async (state, finish) => {
    const r = await propose();
    await request(makeApp()).post(`/approval/${r.correlationId}/approve`).set(approverHeaders()).send({ binding_hash: r.hash });
    expect((await applyEvent(pool, r.id, { type: 'start_execution', payloadHash: r.hash }, repo())).ok).toBe(true);
    expect((await applyEvent(pool, r.id, finish, repo())).ok).toBe(true);
    const run = await listed(r.correlationId, state);
    expect(run['current_state']).toBe(state);
    expect(run['decided_by']).toBe(APPROVER_ID);
    expect(run['decided_at']).toBe(await eventAt(r.id, 'approved'));
    expect(run['decided_at']).not.toBe(run['updated_at']);
  });

  it('rejected by an approver: the rejecting approver', async () => {
    const r = await propose();
    const res = await request(makeApp()).post(`/approval/${r.correlationId}/reject`).set(approverHeaders()).send({});
    expect(res.status).toBe(200);
    const run = await listed(r.correlationId, 'rejected');
    expect(run['decided_by']).toBe(APPROVER_ID);
    expect(run['decided_at']).toBe(await eventAt(r.id, 'rejected'));
  });

  it('rejected because the payload did not match: decided_by null, decided_at still set', async () => {
    const r = await propose();
    const res = await applyEvent(pool, r.id, { type: 'approve', approverId: APPROVER_ID, payloadHash: 'f'.repeat(64) }, repo());
    expect(res).toMatchObject({ ok: true, state: 'rejected' });
    const { rows } = await pool.query<{ reason: string }>(
      `SELECT metadata->>'reason' AS reason FROM audit_events WHERE action_run_id = $1 AND event_type = 'rejected'`, [r.id]);
    expect(rows[0]!.reason).toBe('PAYLOAD_HASH_MISMATCH');
    const run = await listed(r.correlationId, 'rejected');
    expect(run['decided_by']).toBeNull();
    expect(run['decided_at']).toBe(await eventAt(r.id, 'rejected'));
  });

  it.each(['expired', 'blocked', 'failed'])('%s with no approve or reject decision: both null', async (state) => {
    const { correlationId } = await seedRun({ state });
    const run = await listed(correlationId, state);
    expect(run['decided_by']).toBeNull();
    expect(run['decided_at']).toBeNull();
  });

  it('pending runs: both null, and no detail_viewed events are written', async () => {
    const r = await propose();
    const before = await pool.query(`SELECT count(*)::int AS n FROM audit_events WHERE event_type = 'detail_viewed'`);
    const run = await listed(r.correlationId, 'pending_approval');
    const after = await pool.query(`SELECT count(*)::int AS n FROM audit_events WHERE event_type = 'detail_viewed'`);
    expect(run['decided_by']).toBeNull();
    expect(run['decided_at']).toBeNull();
    expect(after.rows[0].n).toBe(before.rows[0].n);
    expect(run).not.toHaveProperty('payload');
  });
});

// ---------------------------------------------------------------------------
// payload_hash (the binding hash, for checking receipts in the UI)
// ---------------------------------------------------------------------------

describe('GET /runs — payload_hash', () => {
  // Fresh schema: earlier tests in this file use up the agent's escalation cap
  // (10 per 5 min), which would block the proposal below. Last block in the file.
  beforeAll(async () => { await resetAndMigrate(pool); });

  it('is the run\'s binding hash: equals bindingHash(tool, catalog_version, payload) and the detail route\'s binding_hash', async () => {
    const payload = { x: 7 };
    const res = await request(makeApp()).post('/actions').set(agentHeaders())
      .send({ idempotency_key: `idem-hash-${randomUUID()}`, tool_name: 'test_write', payload });
    expect(res.status).toBe(202);
    const correlationId = res.body.correlation_id as string;

    const list = await request(makeApp()).get('/runs?state=pending_approval&limit=100').set(approverHeaders());
    const run = (list.body.runs as Array<Record<string, unknown>>).find(r => r['correlation_id'] === correlationId)!;
    expect(run['payload_hash']).toMatch(/^[0-9a-f]{64}$/);

    const { rows } = await pool.query<{ catalog_version: string | null }>(
      'SELECT catalog_version FROM action_runs WHERE correlation_id = $1', [correlationId]);
    expect(run['payload_hash']).toBe(bindingHash('test_write', rows[0]!.catalog_version, payload));

    const detail = await request(makeApp()).get(`/approval/${correlationId}/detail`).set(approverHeaders());
    expect(detail.status).toBe(200);
    expect(run['payload_hash']).toBe(detail.body.binding_hash);
  });

  it('is present for every state, including decided ones', async () => {
    const seeded = await seedRun({ state: 'rejected' });
    const res = await request(makeApp()).get('/runs?state=rejected&limit=100').set(approverHeaders());
    const run = (res.body.runs as Array<Record<string, unknown>>).find(r => r['correlation_id'] === seeded.correlationId)!;
    expect(run['payload_hash']).toBe('0'.repeat(64));
  });

  it('agents still cannot list runs, so never see it', async () => {
    const res = await request(makeApp()).get('/runs').set(agentHeaders());
    expect(res.status).toBe(403);
    expect(JSON.stringify(res.body)).not.toContain('payload_hash');
  });

  it('listing still writes no audit events', async () => {
    await seedRun({});
    const before = await pool.query('SELECT count(*)::int AS n FROM audit_events');
    await request(makeApp()).get('/runs?state=pending_approval&limit=100').set(approverHeaders());
    const after = await pool.query('SELECT count(*)::int AS n FROM audit_events');
    expect(after.rows[0].n).toBe(before.rows[0].n);
  });
});

// ---------------------------------------------------------------------------
// Input validation
