import { Pool } from 'pg';
import { join } from 'node:path';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { createApp } from '../src/app';
import { loadConfig, GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { ToolCatalog } from '../src/tools/registry';
import { appendAuditEvent } from '../src/audit/writer';
import { withClient } from '../src/db/pool';
import { testDatabaseUrl } from './helpers/testDb';

const FIXTURES_CATALOG = join(__dirname, 'fixtures', 'tools.json');
const DB_URL           = testDatabaseUrl();

const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';
const AGENT_ID       = 'agent-audit-001';
const APPROVER_ID    = 'approver-audit-001';
const ENC_KEY_HEX    = 'c'.repeat(64);
const AUDIT_KEY      = 'audit-audit-key-that-is-32chars!';

let pool: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function agentHeaders()    { return { Authorization: `Bearer ${AGENT_TOKEN}` }; }
function approverHeaders() { return { Authorization: `Bearer ${APPROVER_TOKEN}` }; }

function makeApp() { return createApp(config, pool, catalog); }

/** Appends one audit event using the real writer (maintains a valid chain). */
async function seedAuditEvent(opts: {
  eventType: string;
  actorId?: string;
  toolName?: string;
  actionRunId?: string;
}): Promise<number> {
  return withClient(pool, async client => {
    try {
      await client.query('BEGIN');
      const ev = await appendAuditEvent(client, {
        actionRunId: opts.actionRunId ?? randomUUID(), correlationId: 'test-correlation',
        eventType:   opts.eventType,
        actorId:     opts.actorId  ?? AGENT_ID,
        toolName:    opts.toolName ?? 'test_write',
        payloadHash: '0'.repeat(64),
      }, config.auditHmacKeys);
      await client.query('COMMIT');
      return ev.seqNo;
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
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
  process.env['REDACTION_HMAC_KEY']       = 'audit-redact-key-that-is-32char!';

  config  = loadConfig();
  pool    = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
  catalog = loadCatalog(FIXTURES_CATALOG).catalog;
});

afterAll(async () => { await pool.end(); });

// ---------------------------------------------------------------------------
// GET /audit — auth
// ---------------------------------------------------------------------------

describe('GET /audit — auth', () => {
  it('returns 401 with no token', async () => {
    const res = await request(makeApp()).get('/audit');
    expect(res.status).toBe(401);
  });

  it('returns 403 for agent token', async () => {
    const res = await request(makeApp()).get('/audit').set(agentHeaders());
    expect(res.status).toBe(403);
  });

  it('returns 200 for approver token on empty log', async () => {
    const res = await request(makeApp()).get('/audit').set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.events).toEqual([]);
    expect(res.body.next_cursor).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// GET /audit — input validation
// ---------------------------------------------------------------------------

describe('GET /audit — input validation', () => {
  it('returns 400 for unknown event_type', async () => {
    const res = await request(makeApp()).get('/audit?event_type=not_an_event').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('event_type');
  });

  it('returns 400 for limit=0', async () => {
    const res = await request(makeApp()).get('/audit?limit=0').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('limit');
  });

  it('returns 400 for limit=201', async () => {
    const res = await request(makeApp()).get('/audit?limit=201').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('limit');
  });

  it('returns 400 for a garbage cursor string', async () => {
    const res = await request(makeApp()).get('/audit?cursor=!!!bad!!!').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });

  it('returns 400 for a cursor missing seq_no', async () => {
    const bad = Buffer.from(JSON.stringify({ not_seq_no: 1 })).toString('base64url');
    const res = await request(makeApp()).get(`/audit?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });

  it('returns 400 for a cursor with negative seq_no', async () => {
    const bad = Buffer.from(JSON.stringify({ seq_no: -1 })).toString('base64url');
    const res = await request(makeApp()).get(`/audit?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });

  it('returns 400 for a cursor with float seq_no', async () => {
    const bad = Buffer.from(JSON.stringify({ seq_no: 1.5 })).toString('base64url');
    const res = await request(makeApp()).get(`/audit?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body.field).toBe('cursor');
  });
});

// ---------------------------------------------------------------------------
// GET /audit — results and filtering
// ---------------------------------------------------------------------------

describe('GET /audit — results', () => {
  it('returns seeded events with correct fields', async () => {
    const seqNo = await seedAuditEvent({ eventType: 'proposed', actorId: AGENT_ID, toolName: 'test_read' });
    const res = await request(makeApp()).get('/audit').set(approverHeaders());
    expect(res.status).toBe(200);

    const ev = (res.body.events as Array<Record<string, unknown>>).find(
      e => (e['seq_no'] as number) === seqNo,
    );
    expect(ev).toBeDefined();
    expect(ev!['event_type']).toBe('proposed');
    expect(ev!['actor_id']).toBe(AGENT_ID);
    expect(ev!['tool_name']).toBe('test_read');
    expect(ev!['created_at']).toBeDefined();
    // Chain links are returned (the Audit log shows them); the key id and the
    // payload hash stay internal.
    expect(ev!['event_hash']).toMatch(/^[0-9a-f]{64}$/);
    expect(ev!['prev_event_hash']).toMatch(/^[0-9a-f]{64}$/);
    expect('hmac_key_id' in ev!).toBe(false);
    expect('payload_hash' in ev!).toBe(false);
  });

  it('filters by tool_name', async () => {
    const seqA = await seedAuditEvent({ eventType: 'proposed', toolName: 'tool_alpha' });
    const seqB = await seedAuditEvent({ eventType: 'proposed', toolName: 'tool_beta' });

    const res = await request(makeApp()).get('/audit?tool_name=tool_alpha').set(approverHeaders());
    expect(res.status).toBe(200);
    const seqs = (res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no);
    expect(seqs).toContain(seqA);
    expect(seqs).not.toContain(seqB);
  });

  it('filters by actor_id', async () => {
    const seqA = await seedAuditEvent({ eventType: 'proposed', actorId: 'actor-aaa' });
    const seqB = await seedAuditEvent({ eventType: 'proposed', actorId: 'actor-bbb' });

    const res = await request(makeApp()).get('/audit?actor_id=actor-aaa').set(approverHeaders());
    expect(res.status).toBe(200);
    const seqs = (res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no);
    expect(seqs).toContain(seqA);
    expect(seqs).not.toContain(seqB);
  });

  it('filters by event_type', async () => {
    const seqApproved = await seedAuditEvent({ eventType: 'approved' });
    const seqRejected = await seedAuditEvent({ eventType: 'rejected' });

    const res = await request(makeApp()).get('/audit?event_type=approved').set(approverHeaders());
    expect(res.status).toBe(200);
    const seqs = (res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no);
    expect(seqs).toContain(seqApproved);
    expect(seqs).not.toContain(seqRejected);
  });

  it('returns events in ascending seq_no order', async () => {
    const seq1 = await seedAuditEvent({ eventType: 'proposed' });
    const seq2 = await seedAuditEvent({ eventType: 'proposed' });

    const res = await request(makeApp()).get('/audit').set(approverHeaders());
    expect(res.status).toBe(200);
    const seqs = (res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no);
    // The seqs we seeded should appear in ascending order
    const idx1 = seqs.indexOf(seq1);
    const idx2 = seqs.indexOf(seq2);
    expect(idx1).toBeGreaterThanOrEqual(0);
    expect(idx2).toBeGreaterThanOrEqual(0);
    expect(idx1).toBeLessThan(idx2);
  });
});

// ---------------------------------------------------------------------------
// GET /audit — pagination
// ---------------------------------------------------------------------------

describe('GET /audit — pagination', () => {
  it('cursor advances to next page and pages do not overlap', async () => {
    // Seed 4 events with a distinctive tool_name so we can filter them cleanly.
    const distinctTool = `page-test-tool-${randomUUID().slice(0, 8)}`;
    const seqs: number[] = [];
    for (let i = 0; i < 4; i++) {
      seqs.push(await seedAuditEvent({ eventType: 'proposed', toolName: distinctTool }));
    }

    const page1 = await request(makeApp())
      .get(`/audit?tool_name=${distinctTool}&limit=2`)
      .set(approverHeaders());
    expect(page1.status).toBe(200);
    expect((page1.body.events as unknown[]).length).toBe(2);
    expect(page1.body.next_cursor).not.toBeNull();

    const page2 = await request(makeApp())
      .get(`/audit?tool_name=${distinctTool}&limit=2&cursor=${page1.body.next_cursor as string}`)
      .set(approverHeaders());
    expect(page2.status).toBe(200);
    expect((page2.body.events as unknown[]).length).toBe(2);

    const page1Seqs = (page1.body.events as Array<{ seq_no: number }>).map(e => e.seq_no);
    const page2Seqs = (page2.body.events as Array<{ seq_no: number }>).map(e => e.seq_no);
    expect(page1Seqs.some(s => page2Seqs.includes(s))).toBe(false);
    // All 4 seeded seqs appear across the two pages
    for (const s of seqs) {
      expect([...page1Seqs, ...page2Seqs]).toContain(s);
    }

    // Third page should be empty
    const page3 = await request(makeApp())
      .get(`/audit?tool_name=${distinctTool}&limit=2&cursor=${page2.body.next_cursor as string}`)
      .set(approverHeaders());
    // page2.next_cursor may be null if exactly 4 items spanned 2 full pages
    if (page2.body.next_cursor !== null) {
      expect(page3.status).toBe(200);
      expect((page3.body.events as unknown[]).length).toBe(0);
    }
  });
});

// ---------------------------------------------------------------------------
// GET /audit — order
// ---------------------------------------------------------------------------

describe('GET /audit — order', () => {
  /** Walks every page for the query and returns the seq_nos in the order received. */
  async function walk(qs: string): Promise<number[]> {
    const seen: number[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 50; i++) {
      const url: string = `/audit?${qs}${cursor ? `&cursor=${cursor}` : ''}`;
      const res = await request(makeApp()).get(url).set(approverHeaders());
      expect(res.status).toBe(200);
      seen.push(...(res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no));
      cursor = res.body.next_cursor as string | null;
      if (cursor === null) return seen;
    }
    throw new Error('pagination did not terminate');
  }

  async function seedTool(n: number): Promise<{ tool: string; seqs: number[] }> {
    const tool = `order-tool-${randomUUID().slice(0, 8)}`;
    const seqs: number[] = [];
    for (let i = 0; i < n; i++) seqs.push(await seedAuditEvent({ eventType: 'proposed', toolName: tool }));
    return { tool, seqs };
  }

  it('defaults to ascending; order=asc is the same', async () => {
    const { tool, seqs } = await seedTool(3);
    expect(await walk(`tool_name=${tool}&limit=2`)).toEqual(seqs);
    expect(await walk(`tool_name=${tool}&limit=2&order=asc`)).toEqual(seqs);
  });

  it('order=desc returns newest first and the cursor walks every row once, in order', async () => {
    const { tool, seqs } = await seedTool(5);
    expect(await walk(`tool_name=${tool}&limit=2&order=desc`)).toEqual([...seqs].reverse());
  });

  it('order=desc first page picks up an event appended after an earlier read', async () => {
    const { tool, seqs } = await seedTool(2);
    const before = await request(makeApp())
      .get(`/audit?tool_name=${tool}&order=desc`).set(approverHeaders());
    expect((before.body.events as Array<{ seq_no: number }>)[0]!.seq_no).toBe(seqs[1]);

    const newest = await seedAuditEvent({ eventType: 'approved', toolName: tool });
    const after = await request(makeApp())
      .get(`/audit?tool_name=${tool}&order=desc`).set(approverHeaders());
    expect((after.body.events as Array<{ seq_no: number }>).map(e => e.seq_no))
      .toEqual([newest, seqs[1], seqs[0]]);
  });

  it('order=desc with a cursor continues below it even after new events arrive', async () => {
    const { tool, seqs } = await seedTool(4);
    const page1 = await request(makeApp())
      .get(`/audit?tool_name=${tool}&order=desc&limit=2`).set(approverHeaders());
    await seedAuditEvent({ eventType: 'proposed', toolName: tool }); // newer than everything
    const page2 = await request(makeApp())
      .get(`/audit?tool_name=${tool}&order=desc&limit=2&cursor=${page1.body.next_cursor as string}`)
      .set(approverHeaders());
    expect((page2.body.events as Array<{ seq_no: number }>).map(e => e.seq_no)).toEqual([seqs[1], seqs[0]]);
    expect(page2.body.next_cursor).toBeNull();
  });

  it('order=desc combines with correlation_id', async () => {
    const r = await insertRun();
    const a = await seedAuditEvent({ eventType: 'proposed', actionRunId: r.id });
    await seedAuditEvent({ eventType: 'proposed' }); // another run, in between
    const b = await seedAuditEvent({ eventType: 'approved', actionRunId: r.id });
    expect(await walk(`correlation_id=${r.correlationId}&order=desc&limit=1`)).toEqual([b, a]);
  });

  it.each([['up'], ['DESC'], ['']])('returns 400 for order=%j', async (bad) => {
    const res = await request(makeApp())
      .get(`/audit?order=${encodeURIComponent(bad)}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ error: 'INVALID_FIELD', field: 'order' });
  });

  it('returns 400 when order is repeated', async () => {
    const res = await request(makeApp()).get('/audit?order=asc&order=desc').set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ field: 'order' });
  });

  it('rejects a cursor used with the other order', async () => {
    const { tool } = await seedTool(3);
    const desc1 = await request(makeApp())
      .get(`/audit?tool_name=${tool}&order=desc&limit=1`).set(approverHeaders());
    const asc1 = await request(makeApp())
      .get(`/audit?tool_name=${tool}&limit=1`).set(approverHeaders());

    const descCursorAsAsc = await request(makeApp())
      .get(`/audit?tool_name=${tool}&limit=1&cursor=${desc1.body.next_cursor as string}`)
      .set(approverHeaders());
    expect(descCursorAsAsc.status).toBe(400);
    expect(descCursorAsAsc.body).toMatchObject({ field: 'cursor' });

    const ascCursorAsDesc = await request(makeApp())
      .get(`/audit?tool_name=${tool}&order=desc&limit=1&cursor=${asc1.body.next_cursor as string}`)
      .set(approverHeaders());
    expect(ascCursorAsDesc.status).toBe(400);
    expect(ascCursorAsDesc.body).toMatchObject({ field: 'cursor' });
  });

  it('keeps the ascending cursor format unchanged ({ seq_no } only)', async () => {
    const { tool } = await seedTool(2);
    const res = await request(makeApp())
      .get(`/audit?tool_name=${tool}&limit=1`).set(approverHeaders());
    const decoded = JSON.parse(Buffer.from(res.body.next_cursor as string, 'base64url').toString('utf8')) as unknown;
    expect(Object.keys(decoded as object)).toEqual(['seq_no']);
  });

  it('rejects a cursor with an unknown dir', async () => {
    const bad = Buffer.from(JSON.stringify({ seq_no: 5, dir: 'sideways' })).toString('base64url');
    const res = await request(makeApp()).get(`/audit?cursor=${bad}`).set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ field: 'cursor' });
  });
});

// ---------------------------------------------------------------------------
// GET /audit — correlation_id filter
// ---------------------------------------------------------------------------

/** Inserts a minimal action_runs row (a fresh proposal: migration 026) and returns its id and correlation_id. */
async function insertRun(): Promise<{ id: string; correlationId: string }> {
  const { rows } = await pool.query<{ id: string; correlation_id: string }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id,
        payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier,
        ttl_expires_at, catalog_version)
     VALUES ($1, $2, 'test_write', 'write', $3, $4, '\\x00', 'k1', 'proposed', 2,
             now() + interval '5 minutes', 'v-test')
     RETURNING id, correlation_id`,
    [randomUUID(), randomUUID(), AGENT_ID, '0'.repeat(64)],
  );
  return { id: rows[0]!.id, correlationId: rows[0]!.correlation_id };
}

describe('GET /audit — correlation_id filter', () => {
  let runA: { id: string; correlationId: string };
  let runB: { id: string; correlationId: string };
  let seqsA: number[];
  let seqsB: number[];

  beforeAll(async () => {
    runA = await insertRun();
    runB = await insertRun();
    // Interleave the two runs' events so seq_no order alone can't separate them.
    seqsA = [];
    seqsB = [];
    seqsA.push(await seedAuditEvent({ eventType: 'proposed', actionRunId: runA.id }));
    seqsB.push(await seedAuditEvent({ eventType: 'proposed', actionRunId: runB.id }));
    seqsA.push(await seedAuditEvent({ eventType: 'escalated', actionRunId: runA.id }));
    seqsB.push(await seedAuditEvent({ eventType: 'escalated', actionRunId: runB.id }));
    seqsA.push(await seedAuditEvent({ eventType: 'approved', actionRunId: runA.id }));
  });

  it("returns only that run's events, in order", async () => {
    const res = await request(makeApp())
      .get(`/audit?correlation_id=${runA.correlationId}`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    const events = res.body.events as Array<{ seq_no: number; action_run_id: string }>;
    expect(events.map(e => e.seq_no)).toEqual(seqsA);
    expect(events.every(e => e.action_run_id === runA.id)).toBe(true);
    expect(res.body.next_cursor).toBeNull();

    const resB = await request(makeApp())
      .get(`/audit?correlation_id=${runB.correlationId}`)
      .set(approverHeaders());
    expect((resB.body.events as Array<{ seq_no: number }>).map(e => e.seq_no)).toEqual(seqsB);
  });

  it('returns an empty list for an unknown correlation_id, not the unfiltered log', async () => {
    const all = await request(makeApp()).get('/audit').set(approverHeaders());
    expect((all.body.events as unknown[]).length).toBeGreaterThan(0);

    const res = await request(makeApp())
      .get(`/audit?correlation_id=${randomUUID()}`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect(res.body.events).toEqual([]);
    expect(res.body.next_cursor).toBeNull();
  });

  it.each([
    ['not-a-uuid'],
    [''],
    ['00000000-0000-0000-0000-00000000000'],   // one hex digit short
    ['00000000-0000-0000-0000-0000000000000'], // one hex digit long
  ])('returns 400 for malformed correlation_id %j', async (bad) => {
    const res = await request(makeApp())
      .get(`/audit?correlation_id=${encodeURIComponent(bad)}`)
      .set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ error: 'INVALID_FIELD', field: 'correlation_id' });
  });

  it('returns 400 when correlation_id is repeated', async () => {
    const res = await request(makeApp())
      .get(`/audit?correlation_id=${runA.correlationId}&correlation_id=${runB.correlationId}`)
      .set(approverHeaders());
    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ field: 'correlation_id' });
  });

  it('combines with event_type', async () => {
    const res = await request(makeApp())
      .get(`/audit?correlation_id=${runA.correlationId}&event_type=approved`)
      .set(approverHeaders());
    expect(res.status).toBe(200);
    expect((res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no)).toEqual([seqsA[2]]);
  });

  it("cursor pagination walks only that run's events", async () => {
    const seen: number[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 10; i++) {
      const qs: string = `correlation_id=${runA.correlationId}&limit=1${cursor ? `&cursor=${cursor}` : ''}`;
      const res = await request(makeApp()).get(`/audit?${qs}`).set(approverHeaders());
      expect(res.status).toBe(200);
      seen.push(...(res.body.events as Array<{ seq_no: number }>).map(e => e.seq_no));
      cursor = res.body.next_cursor as string | null;
      if (cursor === null) break;
    }
    expect(seen).toEqual(seqsA);
  });

  it('still requires the approver role', async () => {
    const res = await request(makeApp())
      .get(`/audit?correlation_id=${runA.correlationId}`)
      .set(agentHeaders());
    expect(res.status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// GET /audit/chain-status — auth
// ---------------------------------------------------------------------------

describe('GET /audit/chain-status — auth', () => {
  it('returns 401 with no token', async () => {
    const res = await request(makeApp()).get('/audit/chain-status');
    expect(res.status).toBe(401);
  });

  it('returns 403 for agent token', async () => {
    const res = await request(makeApp()).get('/audit/chain-status').set(agentHeaders());
    expect(res.status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// GET /audit/chain-status — responses
// ---------------------------------------------------------------------------

describe('GET /audit/chain-status — responses', () => {
  const chainStatus = () => request(makeApp()).get('/audit/chain-status').set(approverHeaders());
  const newest = async () => (await pool.query<{ seq_no: string; event_hash: string }>(
    'SELECT seq_no, event_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1')).rows[0]!;
  const setHead = (seq: number | string, hash: string) =>
    pool.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1', [seq, hash]);

  // Every test may tamper with the head; put the real one back afterwards.
  afterEach(async () => {
    const { rows } = await pool.query<{ seq_no: string; event_hash: string }>(
      'SELECT seq_no, event_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1');
    if (rows[0]) await setHead(rows[0].seq_no, rows[0].event_hash);
  });

  it('normal: head is the newest event and its hash matches → passes', async () => {
    await seedAuditEvent({ eventType: 'approved' });
    const last = await newest();

    const res = await chainStatus();
    expect(res.status).toBe(200);
    expect(res.body.head_matches_events_table).toBe(true);
    expect(res.body.failed_check).toBeNull();
    expect(res.body.head_seq_no).toBe(Number(last.seq_no));
    expect(res.body.newest_seq_no).toBe(Number(last.seq_no));
    expect(res.body.head_event_hash).toBe(last.event_hash);
    expect(res.body.head_event_type).toBe('approved');
    expect(res.body.checked_at).toBeDefined();
    expect(res.body.note).toMatch(/verify-chain/);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('head behind the newest event (events after the head) → fails, even though the head row itself matches', async () => {
    await seedAuditEvent({ eventType: 'proposed' });
    const behind = await newest();
    await seedAuditEvent({ eventType: 'approved' });
    const ahead = await newest();
    // Head points at a real event with its real hash, but a newer event exists.
    await setHead(behind.seq_no, behind.event_hash);

    const res = await chainStatus();
    expect(res.status).toBe(200);
    expect(res.body.head_matches_events_table).toBe(false);
    expect(res.body.failed_check).toBe('head_is_newest');
    expect(res.body.head_seq_no).toBe(Number(behind.seq_no));
    expect(res.body.newest_seq_no).toBe(Number(ahead.seq_no));
  });

  it('head at seq 0 (genesis) while events exist → fails', async () => {
    await seedAuditEvent({ eventType: 'proposed' });
    await setHead(0, '0'.repeat(64));

    const res = await chainStatus();
    expect(res.status).toBe(200);
    expect(res.body.head_matches_events_table).toBe(false);
    expect(res.body.failed_check).toBe('head_is_newest');
    expect(res.body.head_seq_no).toBe(0);
    expect(res.body.newest_seq_no).toBeGreaterThan(0);
  });

  it('head hash mismatch: head seq is the newest event but the hash differs → fails', async () => {
    await seedAuditEvent({ eventType: 'approved' });
    const last = await newest();
    await setHead(last.seq_no, 'f'.repeat(64));

    const res = await chainStatus();
    expect(res.status).toBe(200);
    expect(res.body.head_matches_events_table).toBe(false);
    expect(res.body.failed_check).toBe('head_hash_matches');
    expect(res.body.head_event_hash).toBe('f'.repeat(64));
  });

  it('head points at a seq with no event row → fails', async () => {
    const last = await newest();
    const fakeSeq = Number(last.seq_no) + 9999;
    await setHead(fakeSeq, last.event_hash);

    const res = await chainStatus();
    expect(res.status).toBe(200);
    expect(res.body.head_matches_events_table).toBe(false);
    expect(res.body.failed_check).toBe('head_event_exists');
    expect(res.body.head_seq_no).toBe(fakeSeq);
    expect(res.body.head_event_type).toBeNull();
  });

  it('chain head row missing → 503 CHAIN_HEAD_MISSING', async () => {
    const { rows } = await pool.query('SELECT * FROM audit_chain_head WHERE id = 1');
    await pool.query('DELETE FROM audit_chain_head WHERE id = 1');
    try {
      const res = await chainStatus();
      expect(res.status).toBe(503);
      expect(res.body.error).toBe('CHAIN_HEAD_MISSING');
    } finally {
      const cols = Object.keys(rows[0]);
      await pool.query(
        `INSERT INTO audit_chain_head (${cols.join(', ')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(', ')})`,
        cols.map(c => rows[0][c]));
    }
  });

  it('a concurrent append never causes a false failure (head, event and newest seq come from one snapshot)', async () => {
    await seedAuditEvent({ eventType: 'proposed' });
    const appends = Array.from({ length: 20 }, () => seedAuditEvent({ eventType: 'approved' }));
    const checks = Array.from({ length: 20 }, () => chainStatus());
    const [, results] = await Promise.all([Promise.all(appends), Promise.all(checks)]);
    for (const res of results) {
      expect(res.status).toBe(200);
      expect(res.body.head_matches_events_table).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// Chain links
// ---------------------------------------------------------------------------

describe('GET /audit — event_hash and prev_event_hash', () => {
  const HEX64 = /^[0-9a-f]{64}$/;

  async function all(qs: string): Promise<Array<{ seq_no: number; event_hash: string; prev_event_hash: string }>> {
    const out: Array<{ seq_no: number; event_hash: string; prev_event_hash: string }> = [];
    let cursor: string | null = null;
    do {
      const url: string = `/audit?limit=200${qs}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`;
      const res = await request(makeApp()).get(url).set(approverHeaders());
      expect(res.status).toBe(200);
      out.push(...res.body.events);
      cursor = res.body.next_cursor;
    } while (cursor);
    return out;
  }

  it('every event has both hashes, matching the table', async () => {
    await seedAuditEvent({ eventType: 'proposed' });
    const events = await all('');
    expect(events.length).toBeGreaterThan(0);
    const { rows } = await pool.query<{ seq_no: string; event_hash: string; prev_event_hash: string }>(
      'SELECT seq_no, event_hash, prev_event_hash FROM audit_events ORDER BY seq_no ASC');
    expect(events.map(e => [e.seq_no, e.event_hash, e.prev_event_hash]))
      .toEqual(rows.map(r => [Number(r.seq_no), r.event_hash, r.prev_event_hash]));
    for (const e of events) {
      expect(e.event_hash).toMatch(HEX64);
      expect(e.prev_event_hash).toMatch(HEX64);
    }
  });

  it('ascending with no filter, each prev_event_hash is the previous event_hash; the first links to genesis', async () => {
    await seedAuditEvent({ eventType: 'proposed' });
    await seedAuditEvent({ eventType: 'approved' });
    const events = await all('');
    expect(events[0]!.seq_no).toBe(1);
    expect(events[0]!.prev_event_hash).toBe('0'.repeat(64));
    for (let i = 1; i < events.length; i++) {
      expect(events[i]!.prev_event_hash).toBe(events[i - 1]!.event_hash);
    }
  });

  it('present with order=desc and with filters', async () => {
    const tool = `hash_tool_${randomUUID().slice(0, 8)}`;
    await seedAuditEvent({ eventType: 'proposed', toolName: tool });
    const desc = await all(`&order=desc&tool_name=${tool}&event_type=proposed`);
    expect(desc).toHaveLength(1);
    expect(desc[0]!.event_hash).toMatch(HEX64);
    expect(desc[0]!.prev_event_hash).toMatch(HEX64);
  });
});
