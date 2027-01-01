/**
 * An agent export holds every run's whole window (first own event to last), so overlapping
 * windows repeat events. Over MAX_AGENT_WINDOW_COPIES, an export of more than one run is
 * refused before any window event is loaded, and nothing is recorded. One run never is.
 */
import { join } from 'node:path';
import { Pool, type PoolConfig } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkEvents } from './helpers/junk';
import { hookedPool, type HookedPool } from './helpers/hookedPool';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import { applyEventTx } from '../src/state-machine/repository';
import { createEvidenceService, MAX_AGENT_WINDOW_COPIES } from '../src/services/EvidenceService';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const APPROVER_TOKEN = 'size-approver-token-that-is-32-ch!';
let admin: Pool;
let h: HookedPool;
let config: GatewayConfig;

const pending = (actorId: string) => seedRun(admin, config, { state: 'pending_approval', actorId, ttlSeconds: 86_400 });
const junk = (n: number) => junkEvents(admin, Array.from({ length: n }, () => ({
  runId: null, type: 'circuit_tripped', metadata: {},
})));
async function reject(r: SeededRun): Promise<void> {
  const c = await admin.connect();
  try {
    await c.query('BEGIN');
    expect((await applyEventTx(c, r.id, { type: 'reject', approverId: 'size-approver' }, config)).ok).toBe(true);
    await c.query('COMMIT');
  } finally { c.release(); }
}
/** What the windows hold, from the table: per run, from the event before its first to its last (here all within the reach of its last proof event). */
async function copies(agent: string): Promise<number> {
  const { rows } = await admin.query<{ n: number }>(
    `SELECT sum(hi - lo + 1)::int AS n FROM (SELECT greatest(1, min(e.seq_no) - 1) AS lo, max(e.seq_no) AS hi
       FROM audit_events e JOIN action_runs r ON r.id = e.action_run_id WHERE r.actor_id = $1 GROUP BY r.id) w`, [agent]);
  return rows[0]!.n;
}
const head = async () => (await admin.query<{ s: string }>('SELECT seq_no AS s FROM audit_chain_head')).rows[0]!.s;
const range = (): [Date, Date] => [new Date(Date.now() - 3600_000), new Date(Date.now() + 3600_000)];
const windowReads = () => h.sent.filter(s => s.includes('seq_no BETWEEN')).length;

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'size-agent', AGENT_TOKEN: 'size-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'size-approver', APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:size-audit-key-that-is-32-chars!!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'6'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'size-redaction-key-that-is-32-ch!!', EXECUTOR_ENABLED: 'false',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  h = hookedPool({ connectionString: DB_URL, max: 4 } as PoolConfig, () => undefined);

  // One flood inside three agents' windows, so each case costs no flood of its own.
  const under = await pending('agent-under');
  const over = await pending('agent-over');
  const large = await pending('agent-large');
  await junk(MAX_AGENT_WINDOW_COPIES - 10);
  await reject(under);
  await junk(1);
  await reject(over);
  await junk(20);
  await reject(large);
  // A second, short run each (its window: the event before it, its proposal, its block).
  for (const a of ['agent-under', 'agent-over']) await seedRun(admin, config, { state: 'blocked', actorId: a });
});
afterAll(async () => { await h?.pool.end(); await admin?.end(); });
beforeEach(() => { h.sent.length = 0; });

it('at the limit: exported in full', async () => {
  expect(await copies('agent-under')).toBe(MAX_AGENT_WINDOW_COPIES);
  const bundle = await createEvidenceService(h.pool, config).getAgentEvidence('agent-under', ...range(), 'size-approver');
  if (typeof bundle !== 'object' || !('runs' in bundle)) throw new Error(`refused: ${JSON.stringify(bundle)}`);
  expect(bundle.runs).toHaveLength(2);
  expect(bundle.runs.reduce((n, r) => n + r.audit_events.length, 0)).toBe(MAX_AGENT_WINDOW_COPIES);
});

it('one over: 400 before any window event is read, and no evidence_exported event', async () => {
  expect(await copies('agent-over')).toBe(MAX_AGENT_WINDOW_COPIES + 1);
  const before = await head();
  const http = createApp(config, h.pool, loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog);
  try {
    const [from, to] = range();
    const res = await request(http).get('/agents/agent-over/evidence').query({ from: from.toISOString(), to: to.toISOString() })
      .set('Authorization', `Bearer ${APPROVER_TOKEN}`);
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: 'EXPORT_TOO_LARGE', message: expect.stringMatching(/narrow the time window or export single runs/) });
  } finally { http.stop(); }
  expect(windowReads()).toBe(0);
  expect(await head()).toBe(before);
});

it('one run over the limit by itself: exported, as an agent export and alone', async () => {
  const size = await copies('agent-large');
  expect(size).toBeGreaterThan(MAX_AGENT_WINDOW_COPIES);
  const svc = createEvidenceService(h.pool, config);
  const bundle = await svc.getAgentEvidence('agent-large', ...range(), 'size-approver');
  expect(typeof bundle === 'object' && 'runs' in bundle && bundle.runs.map(r => r.audit_events.length)).toEqual([size]);
  const { rows } = await admin.query<{ id: string }>(`SELECT correlation_id AS id FROM action_runs WHERE actor_id = 'agent-large'`);
  const alone = await svc.getRunEvidence(rows[0]!.id, 'size-approver');
  // Longer than before by a few: the agent export's own evidence_exported event is within the reach.
  expect(typeof alone === 'object' && alone !== null && 'runs' in alone && alone.runs[0]!.audit_events.length).toBeGreaterThan(size);
});
