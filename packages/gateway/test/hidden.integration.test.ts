/**
 * The hidden and unchecked counts of the queue (src/runIndex/hidden.ts) against the
 * database: never a genuine run reported as hidden, whatever the index has or hasn't
 * followed (behind, building, two instances, a restored database), and `exact` only
 * for a count that is right for one moment.
 */
import { join } from 'node:path';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import { ProposalVerdicts } from '../src/audit/proposals';
import { RunIndex } from '../src/runIndex';
import { computeHidden } from '../src/runIndex/hidden';
import { setLocalEventSink } from '../src/runIndex/localEvents';
import { applyEventTx } from '../src/state-machine/repository';
import { resetHiddenCounts_TEST_ONLY } from '../src/routes/runs';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'hidden-app-pw-not-a-secret';
const APPROVER_TOKEN = 'hidden-approver-token-that-is-32-c!';
let admin: Pool;
let app: Pool;
let config: GatewayConfig;
const indexes: RunIndex[] = [];

const FROZEN = { followIntervalMs: 3_600_000, refreshMs: 3_600_000, reconcileIntervalMs: 3_600_000 };

/** An index that only follows when told to (frozen timers), with its own verdict cache. */
async function index(opts: Partial<ConstructorParameters<typeof RunIndex>[1]> = {}, wait = true): Promise<RunIndex> {
  const idx = new RunIndex(app, { keys: config.auditHmacKeys, warnEntries: 100_000, verdicts: new ProposalVerdicts(), ...FROZEN, ...opts });
  idx.start();
  setLocalEventSink(null);
  indexes.push(idx);
  const end = Date.now() + 30_000;
  while (wait && idx.indexState !== 'ready') {
    if (Date.now() > end) throw new Error('timed out');
    await new Promise(r => setTimeout(r, 20));
  }
  return idx;
}

const pending = () => seedRun(admin, config, { state: 'pending_approval', actorId: 'hidden-agent', payload: { n: Math.random() } });
const count = (idx: RunIndex, over: Partial<Parameters<typeof computeHidden>[3]> = {}) =>
  computeHidden(app, idx, 'pending_approval', { keys: config.auditHmacKeys, capOverHinted: 10_000, verdicts: new ProposalVerdicts(), ...over });
async function transition(run: SeededRun, ev: Parameters<typeof applyEventTx>[2]): Promise<void> {
  const c = await admin.connect();
  try { await c.query('BEGIN'); await applyEventTx(c, run.id, ev, config); await c.query('COMMIT'); } finally { c.release(); }
}

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'hidden-agent', AGENT_TOKEN: 'hidden-agent-token-that-is-32-chars',
    APPROVER_ID: 'hidden-approver', APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:hidden-audit-key-that-is-32-chars!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'8'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'hidden-redaction-key-that-32-chars', EXECUTOR_ENABLED: 'false',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  admin = new Pool({ connectionString: DB_URL, max: 6 });
});
beforeEach(async () => {
  await app?.end();
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 6 });
  resetHiddenCounts_TEST_ONLY();
});
afterEach(async () => { for (const i of indexes.splice(0)) await i.stop(); });
afterAll(async () => { await app?.end(); await admin.end(); });

it('the reported case: five genuine pending runs, two approved elsewhere before the index followed it: none hidden, exactly', async () => {
  const runs: SeededRun[] = [];
  for (let i = 0; i < 5; i++) runs.push(await pending());
  const idx = await index();
  for (const r of runs.slice(0, 2)) await transition(r, { type: 'approve', approverId: 'hidden-approver', payloadHash: r.hash });
  expect(idx.store.countInState('pending_approval')).toBe(5); // the hints are behind
  expect(await count(idx)).toEqual({ hidden: 0, unchecked: 0, exact: true, rewound: false });
});

describe('the recent scan is incomplete, or the watermark unusable', () => {
  /** Two genuine entries, junk under a key nobody checked, and a genuine run proposed beyond the scanned window. */
  async function scene(): Promise<RunIndex> {
    await pending(); await pending();
    const idx = await index();
    const [j] = await junkRuns(app, 1, { state: 'pending_approval' });
    await junkRuns(app, 3, { state: 'pending_approval' }); // no proposed event at all
    await junkEvents(app, Array.from({ length: 8 }, () => junkProposal(j!)));
    await pending(); // proposed 9 events after the watermark
    return idx;
  }

  it('beyond the scanned window: the genuine run is unchecked, not hidden, and so is every other row not known to be junk', async () => {
    const idx = await scene();
    expect(await count(idx, { recentSpan: 5, checkRuns: 0 })).toEqual({ hidden: 0, unchecked: 5, exact: false, rewound: false });
    // Only rows whose check failed become hidden, as many as are checked.
    const verdicts = new ProposalVerdicts();
    const after = await count(idx, { recentSpan: 5, checkRuns: 2, verdicts });
    expect(after.hidden + after.unchecked).toBeGreaterThanOrEqual(4);
    expect(after).toMatchObject({ exact: false });
    expect(after.unchecked).toBe(3);
    expect(await count(idx, { recentSpan: 5, checkRuns: 1000, verdicts })).toEqual({ hidden: 4, unchecked: 0, exact: true, rewound: false });
  });

  it('with a complete scan: rows with no recent proposal are hidden without a check, the new run and the junk naming itself are not', async () => {
    const idx = await scene();
    expect(await count(idx, { checkRuns: 0 })).toEqual({ hidden: 3, unchecked: 2, exact: false, rewound: false });
    expect(await count(idx)).toEqual({ hidden: 4, unchecked: 0, exact: true, rewound: false });
  });

  it('while building: nothing is inferred', async () => {
    await pending();
    await junkRuns(app, 3, { state: 'pending_approval' });
    const idx = await index({ buildStepDelayMs: 5000 }, false);
    expect(await count(idx, { checkRuns: 0 })).toEqual({ hidden: 0, unchecked: 4, exact: false, rewound: false });
    expect(await count(idx)).toEqual({ hidden: 3, unchecked: 0, exact: true, rewound: false });
    await idx.stop();
  }, 60_000);

  it('a restored database: said to be rebuilding at once, and nothing is inferred from the index', async () => {
    const keep = await pending();
    const { rows: [h] } = await admin.query<{ seq_no: string }>('SELECT seq_no FROM audit_chain_head WHERE id = 1');
    await pending();
    const idx = await index();
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL session_replication_role = replica');
      await c.query('DELETE FROM audit_events WHERE seq_no > $1', [h!.seq_no]);
      await c.query('DELETE FROM action_runs WHERE id <> $1', [keep.id]);
      await c.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = (SELECT event_hash FROM audit_events WHERE seq_no = $1) WHERE id = 1', [h!.seq_no]);
      await c.query('COMMIT');
    } finally { c.release(); }
    const again = await pending(); // new events now hold the seq_nos the index had followed
    await pending();
    await junkRuns(app, 2, { state: 'pending_approval' });
    expect(await count(idx, { checkRuns: 0 })).toEqual({ hidden: 0, unchecked: 4, exact: false, rewound: true });

    const http = createApp(config, app, loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog, undefined, undefined, undefined, { runIndex: idx });
    const res = await request(http).get('/runs?state=pending_approval').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
    http.stop();
    expect(res.status).toBe(200);
    expect(res.body.run_index).toEqual({ state: 'rebuilding', behind: true });
    expect(res.body).toMatchObject({ unverified_hidden: 2, unverified_unchecked: 0 });
    // The request had the follower look: it finds the restore itself and rebuilds.
    const end = Date.now() + 20_000;
    while (!(idx.indexState === 'ready' && idx.store.has(again.id))) {
      if (Date.now() > end) throw new Error('not rebuilt');
      await new Promise(r => setTimeout(r, 20));
    }
  });
});

it('two instances: each calls the other\'s new runs unchecked or genuine, never hidden, and both settle on the same count', async () => {
  const a = await index();
  const b = await index();
  const va = new ProposalVerdicts();
  const vb = new ProposalVerdicts();
  let junk = 0;
  for (let i = 0; i < 6; i++) {
    setLocalEventSink(events => (i % 2 === 0 ? a : b).noteLocal(events));
    const r = await pending();
    if (i % 3 === 2) await transition(r, { type: 'reject', approverId: 'hidden-approver' });
    setLocalEventSink(null);
    const rows = await junkRuns(app, 2, { state: 'pending_approval' });
    if (i % 2 === 0) await junkEvents(app, rows.map(j => junkProposal(j)));
    junk += 2;
    if (i % 2 === 1) await a.catchUp(1000);
    for (const [idx, verdicts] of [[a, va], [b, vb]] as const) {
      await idx.freshen();
      const quick = await count(idx, { checkRuns: 0, verdicts: new ProposalVerdicts() });
      expect(quick.hidden).toBeLessThanOrEqual(junk);
      if (quick.exact) expect(quick.hidden).toBe(junk);
      expect(await count(idx, { verdicts })).toEqual({ hidden: junk, unchecked: 0, exact: true, rewound: false });
    }
  }
});

it('one request: junk with large events is checked up to the byte limit; the rest is unchecked, and later requests finish it', async () => {
  const idx = await index({}, true);
  const rows = await junkRuns(app, 4, { state: 'pending_approval' });
  await junkEvents(app, rows.map(j => ({ ...junkProposal(j), metadata: { ...junkProposal(j).metadata, pad: 'x'.repeat(1024 * 1024) } })));
  const verdicts = new ProposalVerdicts();
  const o = { verdicts, checkBytes: 1.5 * 1024 * 1024 };
  expect(await count(idx, o)).toEqual({ hidden: 2, unchecked: 2, exact: false, rewound: false });
  expect(await count(idx, o)).toEqual({ hidden: 4, unchecked: 0, exact: true, rewound: false });
});
