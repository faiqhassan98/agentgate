/**
 * Evidence exports over data the gateway can't verify (E1): junk never refuses an
 * export and is never dropped silently. Events naming a run that fail verification,
 * and runs left out of an agent export, are counted in the signed bundle and in
 * verify-evidence's output (with those under an unknown key id apart: they may be
 * genuine). Metadata of unverified events is carried up to a byte budget per bundle.
 */
import { generateKeyPairSync, createPublicKey, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, seedRunTx, type SeededRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns, type JunkEvent } from './helpers/junk';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { UNVERIFIED_META_BUDGET_BYTES, UNVERIFIED_REACH, type EvidenceBundle } from '../src/services/EvidenceService';

jest.setTimeout(120_000);

const APPROVER_TOKEN = 'evu-approver-token-that-is-32-chars';
const signing = generateKeyPairSync('ed25519');
const keyPem = createPublicKey(signing.privateKey).export({ type: 'spki', format: 'pem' }) as string;

let db: Pool;
let config: GatewayConfig;
let http: ReturnType<typeof createApp>;
let tmp = '';
let agents = 0;

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: testDatabaseUrl(), AGENT_ID: 'evu-agent', AGENT_TOKEN: 'evu-agent-token-that-is-32-chars-ok',
    APPROVER_ID: 'evu-approver', APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:evu-audit-key-that-is-32-chars-ok!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'6'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'evu-redaction-key-that-is-32-chars', EXECUTOR_ENABLED: 'false',
    RECEIPT_SIGNING_KEYS: `rk1:${(signing.privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer).toString('base64url')}`,
    RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  db = new Pool({ connectionString: testDatabaseUrl(), max: 6 });
  await resetAndMigrate(db);
  http = createApp(config, db, loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog);
  tmp = mkdtempSync(join(tmpdir(), 'pactra-evu-'));
});
afterAll(async () => { http.stop(); rmSync(tmp, { recursive: true, force: true }); await db.end(); });

const agent = () => `evu-agent-${++agents}`;
const run = (actorId: string) => seedRun(db, config, { state: 'pending_approval', actorId });
/** Ends a pending run with junk naming it in between, so the junk is inside its window. */
async function finish(r: SeededRun): Promise<void> {
  const { applyEventTx } = await import('../src/state-machine/repository');
  const c = await db.connect();
  try { await c.query('BEGIN'); await applyEventTx(c, r.id, { type: 'reject', approverId: 'evu-approver' }, config); await c.query('COMMIT'); } finally { c.release(); }
}
const junk = (r: SeededRun, over: Partial<JunkEvent> = {}): JunkEvent => ({ runId: r.id, type: 'quorum_vote', metadata: { correlation_id: r.correlationId }, ...over });

const single = (r: SeededRun) => request(http).get(`/actions/${r.correlationId}/evidence`).set('Authorization', `Bearer ${APPROVER_TOKEN}`);
const range = (actor: string) => request(http).get(`/agents/${actor}/evidence`)
  .query({ from: new Date(Date.now() - 3600_000).toISOString(), to: new Date(Date.now() + 3600_000).toISOString() })
  .set('Authorization', `Bearer ${APPROVER_TOKEN}`);

function verify(bundle: unknown) {
  const file = join(tmp, `${randomUUID()}.json`);
  const keyFile = join(tmp, 'keys.pem');
  writeFileSync(file, JSON.stringify(bundle));
  writeFileSync(keyFile, `# key_id: rk1\n${keyPem}`);
  const r = runVerifyEvidence({ bundleFile: file, keyFile, trustEmbedded: false });
  return { exitCode: r.exitCode, warnings: r.warnings, out: JSON.parse(r.output) as Record<string, unknown> };
}

it('nothing unverified: the bundle has none of the new fields (older verify-evidence versions accept it)', async () => {
  const a = agent();
  const r = await run(a);
  await finish(r);
  for (const res of [await single(r), await range(a)]) {
    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('excluded_runs');
    expect(res.body.runs[0]).not.toHaveProperty('unverified_events');
    const v = verify(res.body);
    expect(v).toMatchObject({ exitCode: 0, warnings: [], out: { ok: true, runs: 1 } });
    expect(v.out).not.toHaveProperty('unverified_events');
    expect(v.out).not.toHaveProperty('excluded_runs');
  }
});

it('events naming a run that fail verification are counted, inside and after its window, unknown key ids apart; verify-evidence says so', async () => {
  const r = await run(agent());
  await junkEvents(db, [junk(r), junk(r, { keyId: 'k-old' }), junk(r, { type: 'detail_viewed' })]);
  await finish(r);
  await junkEvents(db, [junk(r, { type: 'approved', keyId: 'k-old' })]);
  const { rows } = await db.query<{ seq_no: string }>(`SELECT seq_no FROM audit_events WHERE action_run_id = $1 AND actor_id = 'junk-agent' ORDER BY seq_no`, [r.id]);
  const seqs = rows.map(x => Number(x.seq_no));
  const res = await single(r);
  expect(res.status).toBe(200);
  const b = res.body as EvidenceBundle;
  const got = b.runs[0]!;
  expect(got.current_state).toBe('rejected');
  expect(got.unverified_events).toEqual({ count: 4, unknown_key_id: 2, seq_nos: seqs });
  // Close to the run's events, they are in the window: marked, and listed as naming the run.
  expect(got.audit_events[got.audit_events.length - 1]!.seq_no).toBe(seqs[3]);
  expect(got.run_seq_nos).toEqual(expect.arrayContaining(seqs));
  expect(got.audit_events.filter(e => e.unverified).map(e => e.seq_no)).toEqual(seqs);

  const v = verify(b);
  expect(v.exitCode).toBe(0);
  expect(v.out['unverified_events']).toEqual([{ correlation_id: r.correlationId, count: 4, unknown_key_id: 2, seq_nos: seqs }]);
  expect(v.warnings.join('\n')).toMatch(/4 audit event\(s\) naming run .* could not be verified.*2 of them are under an audit key id the gateway does not hold and may be genuine/);
  // The count is signed.
  got.unverified_events!.count = 0;
  expect(verify(b)).toMatchObject({ exitCode: 1, out: { reason: 'BUNDLE_SIG_INVALID' } });
});

it('a junk event naming a run long after it ended is counted, but does not stretch its window', async () => {
  const r = await run(agent());
  await finish(r);
  const { rows: [end] } = await db.query<{ s: string }>('SELECT max(seq_no) AS s FROM audit_events WHERE action_run_id = $1', [r.id]);
  const last = Number(end!.s);
  // Unrelated events up to the reach, then one naming the run at the edge of it, and one past it.
  await junkEvents(db, Array.from({ length: UNVERIFIED_REACH - 1 }, () => ({ runId: null, type: 'circuit_tripped', metadata: {} })));
  const b1 = (await single(r)).body as EvidenceBundle; // its own export adds an evidence_exported event naming the run
  expect(b1.runs[0]!.audit_events[b1.runs[0]!.audit_events.length - 1]!.seq_no).toBe(last);
  const { rows: [exp] } = await db.query<{ s: string }>('SELECT max(seq_no) AS s FROM audit_events WHERE action_run_id = $1', [r.id]);
  const from = Number(exp!.s);
  await junkEvents(db, Array.from({ length: UNVERIFIED_REACH - 1 }, () => ({ runId: null, type: 'circuit_tripped', metadata: {} })));
  await junkEvents(db, [junk(r), junk(r)]); // from + REACH, from + REACH + 1
  const b2 = (await single(r)).body as EvidenceBundle;
  const got = b2.runs[0]!;
  expect(got.audit_events[got.audit_events.length - 1]!.seq_no).toBe(from + UNVERIFIED_REACH);
  expect(got.run_seq_nos).toContain(from + UNVERIFIED_REACH);
  expect(got.run_seq_nos).not.toContain(from + UNVERIFIED_REACH + 1);
  expect(got.unverified_events).toEqual({ count: 2, unknown_key_id: 0, seq_nos: [from + UNVERIFIED_REACH, from + UNVERIFIED_REACH + 1] });
  expect(verify(b2)).toMatchObject({ exitCode: 0 });
});

it('metadata of unverified events: carried up to the budget, then left out with a flag; the links still verify', async () => {
  const r = await run(agent());
  const pad = 300 * 1024;
  await junkEvents(db, Array.from({ length: 6 }, () => junk(r, { metadata: { correlation_id: r.correlationId, pad: 'x'.repeat(pad) } })));
  await junkEvents(db, [junk(r, { metadata: { correlation_id: r.correlationId, small: 1 } })]);
  await finish(r);
  const res = await single(r);
  expect(res.status).toBe(200);
  const events = (res.body as EvidenceBundle).runs[0]!.audit_events.filter(e => e.unverified);
  expect(events.map(e => e.meta_omitted_reason ?? 'kept')).toEqual(['kept', 'kept', 'kept', 'unverified_budget', 'unverified_budget', 'unverified_budget', 'kept']);
  expect(events.filter(e => e.meta_omitted).every(e => e.meta === null)).toBe(true);
  expect(JSON.stringify(events.map(e => e.meta)).length).toBeLessThanOrEqual(UNVERIFIED_META_BUDGET_BYTES);
  // The genuine events keep theirs.
  expect((res.body as EvidenceBundle).runs[0]!.audit_events.filter(e => !e.unverified && e.seq_no > 1).every(e => e.meta !== null)).toBe(true);
  expect(verify(res.body)).toMatchObject({ exitCode: 0 });
});

it('an agent export over more junk rows than its limit: not refused, and the runs left out are counted, signed and reported', async () => {
  const a = agent();
  const good = [await run(a), await run(a)];
  const rows = await junkRuns(db, 1200, { state: 'pending_approval', actor: a });
  await junkEvents(db, [...rows.slice(0, 3).map(j => junkProposal(j, { actor: a })), ...rows.slice(3, 5).map(j => junkProposal(j, { actor: a, keyId: 'k-old' }))]);
  const res = await range(a);
  expect(res.status).toBe(200);
  const b = res.body as EvidenceBundle;
  expect(b.runs.map(x => x.correlation_id)).toEqual(good.map(g => g.correlationId));
  expect(b.excluded_runs).toMatchObject({ count: 1200, unverified_proposal: 1200, unknown_key_id: 2, unproven: 0 });
  // Named only if they may be genuine (unknown key id); rows that are no run are counted.
  expect([...b.excluded_runs!.unknown_key_correlation_ids].sort()).toEqual(rows.slice(3, 5).map(j => j.correlationId).sort());
  for (const j of rows.slice(0, 3)) expect(JSON.stringify(b)).not.toContain(j.correlationId);
  const v = verify(b);
  expect(v).toMatchObject({ exitCode: 0, out: { ok: true, runs: 2, excluded_runs: { count: 1200, unknown_key_id: 2 } } });
  expect(v.warnings.join('\n')).toMatch(/1200 run\(s\).*not in the bundle.*2 of them/);
  // Asked again (the verdicts are cached now): the same answer.
  expect((await range(a)).body.excluded_runs).toEqual(b.excluded_runs);
  for (const tampered of [{ ...b, excluded_runs: undefined }, { ...b, excluded_runs: { ...b.excluded_runs, count: 1 } }]) {
    expect(verify(tampered)).toMatchObject({ exitCode: 1, out: { reason: 'BUNDLE_SIG_INVALID' } });
  }
  expect(verify({ ...b, excluded_runs: { count: 'many' } })).toMatchObject({ exitCode: 1, out: { reason: 'BUNDLE_SCHEMA' } });
});

it('only junk rows for the agent: 404 that says how many were left out', async () => {
  const a = agent();
  await junkRuns(db, 3, { state: 'pending_approval', actor: a });
  const res = await range(a);
  expect(res.status).toBe(404);
  expect(res.body).toMatchObject({ error: 'NOT_FOUND', excluded_runs: { count: 3, unverified_proposal: 3 } });
  const none = await range('evu-nobody');
  expect(none.status).toBe(404);
  expect(none.body).not.toHaveProperty('excluded_runs');
});

it('the 500-run limit counts genuine runs only', async () => {
  const a = agent();
  const c = await db.connect();
  try {
    await c.query('BEGIN');
    for (let i = 0; i < 501; i++) await seedRunTx(c, config, { state: 'proposed', actorId: a, noCiphertext: true });
    await c.query('COMMIT');
  } finally { c.release(); }
  const res = await range(a);
  expect(res.status).toBe(400);
  expect(res.body.error).toBe('RANGE_TOO_MANY_RUNS');
});
