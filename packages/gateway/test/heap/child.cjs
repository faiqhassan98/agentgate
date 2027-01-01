/**
 * One path of the built gateway (dist/), run alone in this process so its heap limit
 * (--max-old-space-size) applies to that path only: started by heapHarness.ts.
 *   node --max-old-space-size=N child.cjs <path>     (HEAP_* environment, throwaway values)
 * Prints one line, HEAP_RESULT <json>: what the path answered. The harness checks it.
 */
const { join } = require('node:path');
const { createServer, request } = require('node:http');
const D = join(__dirname, '..', '..', 'dist');
const { Pool } = require(join(__dirname, '..', '..', 'node_modules', 'pg'));

const path = process.argv[2];
const F = JSON.parse(process.env.HEAP_FIXTURE);
const { loadConfig } = require(`${D}/config.js`);
const { RunIndex } = require(`${D}/runIndex/index.js`);
const { createApp } = require(`${D}/app.js`);
const { loadCatalog } = require(`${D}/tools/catalog.js`);
const { claimAndRun } = require(`${D}/executor/worker.js`);
const { createExecutor } = require(`${D}/executor/index.js`);
const sweeper = require(`${D}/sweeper/index.js`);
const { runVerify } = require(`${D}/cli/verify-chain.js`);
const { recoverRuns } = require(`${D}/cli/recover-runs.js`);
const { registerAuditKeys } = require(`${D}/cli/register-audit-keys.js`);
const repair = require(`${D}/receipt/repair.js`);
const { findProposedRun } = require(`${D}/services/ActionService.js`);
const { batchFlush } = require(`${D}/audit/writer.js`);

const config = { ...loadConfig(), catalogVersion: 'heap-catalog' };
const { catalog } = loadCatalog(join(__dirname, '..', 'fixtures', 'tools.json'));
const pool = new Pool({ connectionString: process.env.HEAP_APP_URL, max: 10, connectionTimeoutMillis: 120_000 });
const admin = new Pool({ connectionString: process.env.HEAP_ADMIN_URL, max: 2 });
const connector = { call: async () => ({ ok: true, data: { ok: 1 } }) };
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(cond, what) {
  const end = Date.now() + 600_000;
  while (!(await cond())) { if (Date.now() > end) throw new Error(`timed out: ${what}`); await sleep(100); }
}

async function startIndex() {
  const idx = new RunIndex(pool, { keys: config.auditHmacKeys, warnEntries: 100_000, refreshMs: 2000 });
  idx.start();
  await until(() => idx.indexState === 'ready', 'index build');
  await until(() => idx.catchUp(5000), 'index follow');
  return idx;
}

async function server(runIndex) {
  const app = createApp(config, pool, catalog, undefined, undefined, undefined, runIndex ? { runIndex } : {});
  const s = createServer(app);
  await new Promise(r => s.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${s.address().port}`;
  // node:http, not fetch: fetch gives up after 300 s without headers, and here requests queue for the byte budget.
  const get = async (url, token = process.env.APPROVER_TOKEN) => {
    const body = await new Promise((resolve, reject) => {
      request(base + url, { headers: { authorization: `Bearer ${token}` } }, resolve).on('error', reject).end();
    });
    const res = {
      body,
      async text() { const parts = []; for await (const c of body) parts.push(c); return Buffer.concat(parts).toString('utf8'); },
      async json() { return JSON.parse(await this.text()); },
    };
    if (body.statusCode !== 200) throw new Error(`${url}: ${body.statusCode} ${(await res.text()).slice(0, 200)}`);
    return res;
  };
  return { get, close: () => { app.stop(); s.closeAllConnections(); s.close(); } };
}

const ids = body => body.runs.map(r => r.id).sort();
const evidenceUrl = () => `/agents/${F.agent}/evidence?from=${encodeURIComponent(F.from)}&to=${encodeURIComponent(F.to)}`;
const summary = b => b.runs.map(r => ({
  cid: r.correlation_id, state: r.current_state, own: r.run_seq_nos.length, unverified: r.unverified_events?.count ?? 0,
  resultUnverified: r.execution_result_unverified === true,
})).sort((x, y) => (x.cid < y.cid ? -1 : 1));

/**
 * One response read as it arrives: its size, how many events it lists, and its last bytes. The
 * client shares this process with the gateway, so it must not keep a page (up to 16 MB) on the heap.
 */
async function measure(res) {
  const mark = Buffer.from('"seq_no":');
  let bytes = 0;
  let events = 0;
  let tail = Buffer.alloc(0);
  for await (const chunk of res.body) {
    bytes += chunk.length;
    // A mark can span two chunks: look at the join on its own.
    const join = Buffer.concat([tail.subarray(-(mark.length - 1)), chunk.subarray(0, mark.length - 1)]);
    for (let at = join.indexOf(mark); at !== -1; at = join.indexOf(mark, at + 1)) events++;
    for (let at = chunk.indexOf(mark); at !== -1; at = chunk.indexOf(mark, at + mark.length)) events++;
    tail = Buffer.concat([tail, chunk.subarray(-300)]).subarray(-300);
  }
  return { bytes, events, tail: tail.toString('utf8') };
}

/** Walks GET /audit to the end; only counts are kept. */
async function walkAudit(get) {
  let cursor = '';
  let events = 0;
  let bytes = 0;
  for (;;) {
    const page = await measure(await get(`/audit?limit=200${cursor}`));
    bytes += page.bytes;
    events += page.events;
    const m = /"next_cursor":(?:null|"([^"]{1,200})")\}$/.exec(page.tail);
    if (!m) throw new Error('no next_cursor');
    if (m[1] === undefined) return { events, bytes };
    cursor = `&cursor=${m[1]}`;
  }
}

async function runExecutor(done) {
  const ex = createExecutor(pool, { ...config, executorPollMs: 50, executorBatchSize: 10 }, catalog, connector);
  ex.start();
  await until(done, 'execution');
  await ex.stop();
}
const stateOf = async id => (await admin.query('SELECT current_state AS s FROM action_runs WHERE id = $1', [id])).rows[0]?.s;

const PATHS = {
  async index() {
    const idx = await startIndex();
    await until(async () => { for (let i = 0; i < 10; i++) await idx.reconcileStep(); return idx.status().reconcileCycles > 0; }, 'reconcile');
    const out = { entries: idx.store.ids().sort() };
    await idx.stop();
    return out;
  },
  async queue() {
    const idx = await startIndex();
    const s = await server(idx);
    const body = await (await s.get('/runs?state=pending_approval')).json();
    const history = await (await s.get('/runs?state=executed,rejected&sort=updated_at_desc')).json();
    s.close();
    await idx.stop();
    return {
      pending: ids(body), hidden: body.unverified_hidden, unchecked: body.unverified_unchecked, exact: body.unverified_hidden_exact,
      history: ids(history), verified: [...body.runs, ...history.runs].every(r => r.verified === true),
    };
  },
  async audit() {
    const s = await server();
    const out = await walkAudit(s.get);
    s.close();
    return out;
  },
  async executor() {
    while (await claimAndRun(pool, config, catalog, connector)) { /* until none */ }
    return { state: await stateOf(F.approved) };
  },
  async sweeper() {
    const n = await sweeper.sweepExpiredApprovals(pool, { ...config, sweeperBatchSize: 100 });
    return { expired: n, state: await stateOf(F.expired) };
  },
  async verifyChain() {
    const r = await runVerify({ databaseUrl: process.env.HEAP_ADMIN_URL, keyRing: config.auditHmacKeys, batch: 1000, headFile: null });
    return { exitCode: r.exitCode, output: JSON.parse(r.output) };
  },
  /** The same walk over the junk: every event is loaded and verified (verify-chain itself stops at the first bad one). */
  async walkChain() {
    const { forEachEvent } = require(`${D}/audit/eventReads.js`);
    const { chainedEventFromRow, eventHashProblem } = require(`${D}/audit/chain.js`);
    let good = 0; let bad = 0;
    await forEachEvent(admin, 'true', [], rows => { for (const r of rows) { if (eventHashProblem(chainedEventFromRow(r), config.auditHmacKeys) === null) good++; else bad++; } });
    return { good, bad };
  },
  async registerKeys() {
    // k2 is in the ring, not registered yet, and the earliest event under it is junk of the largest size.
    const refused = await registerAuditKeys(admin, config.auditHmacKeys).then(() => null, e => /does not verify/.test(e.message));
    const r = await registerAuditKeys(admin, config.auditHmacKeys, { overrideUnverified: ['k2'] });
    return { refused, registered: r.registered, overridden: r.overridden };
  },
  async replay() {
    const c = await pool.connect();
    try { await c.query('BEGIN'); const r = await findProposedRun(c, config, F.agent, F.idempotencyKey); await c.query('COMMIT'); return { run: r === null ? null : r.id ?? r }; } finally { c.release(); }
  },
  async append() {
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      const [e] = await batchFlush(c, [{ actionRunId: null, eventType: 'circuit_tripped', actorId: 'system', toolName: 't', payloadHash: '0'.repeat(64) }], config.auditHmacKeys);
      await c.query('ROLLBACK');
      return { type: e.eventType };
    } finally { c.release(); }
  },
  async repair() {
    const ctx = repair.repairContext(config);
    const found = await repair.findCandidates(pool, { since: null, until: null, includeUnmarked: true, skip: [], after: null, limit: 100, minAgeSeconds: 0 });
    const out = [];
    for (const c of found) {
      const p = await repair.proveDecision(pool, ctx, c, { allowUnmarked: true });
      out.push([c.id, p.ok]);
    }
    return { proven: out.filter(x => x[1]).map(x => x[0]).sort(), refused: out.filter(x => !x[1]).length };
  },
  async evidence() {
    const s = await server();
    const b = await (await s.get(evidenceUrl())).json();
    s.close();
    return { runs: summary(b), excluded: b.excluded_runs ?? null, signed: b.signature !== null };
  },
  async recover() {
    const dry = await recoverRuns(admin, config.auditHmacKeys, { apply: false });
    const r = await recoverRuns(admin, config.auditHmacKeys, { apply: true, expectJunk: dry.junkFingerprint, allowFailedVerification: true, allowUnknownKeys: true });
    const { rows } = await admin.query('SELECT count(*)::int AS n FROM action_runs');
    return { genuine: r.genuine, junk: r.junk, left: rows[0].n };
  },
  /** The gateway under load: index, lists, audit log, exports, replays and the executor at the same time. */
  async concurrent() {
    const idx = new RunIndex(pool, { keys: config.auditHmacKeys, warnEntries: 100_000, refreshMs: 2000 });
    idx.start();
    const s = await server(idx);
    let polls = 0;
    const executed = runExecutor(async () => { polls++; return (await stateOf(F.approved)) === 'executed'; }).then(() => performance.now());
    const t0 = performance.now();
    const N = F.concurrency; // requests of each kind at the same time
    const slowestMs = {};
    const many = (kind, count, fn) => Array.from({ length: count }, async () => {
      const answer = await fn();
      slowestMs[kind] = Math.max(slowestMs[kind] ?? 0, Math.round(performance.now() - t0));
      return [kind, answer];
    });
    const answers = await Promise.all([
      ...many('queue', N.lists, async () => ids(await (await s.get('/runs?state=pending_approval')).json())),
      ...many('history', N.lists, async () => ids(await (await s.get('/runs?state=executed,rejected&sort=updated_at_desc')).json())),
      ...many('audit', N.audits, async () => (await walkAudit(s.get)).events > 0),
      ...many('evidence', N.exports, async () => summary(await (await s.get(evidenceUrl())).json()).length),
      ...many('replay', N.replays, async () => (await PATHS.replay()).run),
      ...many('walk', N.walks, async () => (await PATHS.walkChain()).good > 0),
    ]);
    const allDone = performance.now();
    const executedAt = await executed;
    await until(() => idx.indexState === 'ready', 'index build');
    const { byteBudget_TEST_ONLY: b } = require(`${D}/db/byteBudget.js`);
    s.close();
    await idx.stop(); // from here nothing loads: whatever is still held was leaked
    return {
      answers, held: b.bytes.held, waiting: b.bytes.waiting, peakBudget: b.bytes.peak, executedBeforeTheRest: executedAt < allDone,
      executedMs: Math.round(executedAt - t0), allMs: Math.round(allDone - t0), slowestMs, entries: idx.store.size,
    };
  },
};

(async () => {
  const t0 = performance.now();
  const result = await PATHS[path]();
  const ms = Math.round(performance.now() - t0);
  await pool.end();
  await admin.end();
  process.stdout.write(`\nHEAP_RESULT ${JSON.stringify({ result, ms, rssMb: Math.round(process.resourceUsage().maxRSS / 1024) })}\n`, () => process.exit(0));
})().catch(err => { process.stderr.write(`${err.stack}\n`); process.exit(1); });
