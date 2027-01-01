/**
 * Where a run's window ends in an evidence export: at its last verified proof event
 * (PROOF_EVENT_TYPES). Any other event naming the run (an export's own record, a late
 * idempotency mismatch, a view) extends it only within UNVERIFIED_REACH of that one, so
 * exporting a run again doesn't make its bundle larger.
 */
import { createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun, type SeededRun } from './helpers/seedRuns';
import { junkEvents } from './helpers/junk';
import { batchFlush } from '../src/audit/writer';
import type { AuditEventType } from '../src/audit/chain';
import { PROOF_EVENT_TYPES } from '../src/audit/proof';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import { runVerifyEvidence } from '../src/cli/verify-evidence';
import { UNVERIFIED_REACH, type EvidenceBundle, type EvidenceRun } from '../src/services/EvidenceService';

jest.setTimeout(180_000);

const AGENT = 'evw-agent';
const AGENT_TOKEN = 'evw-agent-token-that-is-32-chars-ok';
const APPROVER_TOKEN = 'evw-approver-token-that-is-32-chars';
const signing = generateKeyPairSync('ed25519');
const keyPem = createPublicKey(signing.privateKey).export({ type: 'spki', format: 'pem' }) as string;

let db: Pool;
let config: GatewayConfig;
let http: ReturnType<typeof createApp>;
let tmp = '';

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: testDatabaseUrl(), AGENT_ID: AGENT, AGENT_TOKEN,
    APPROVER_ID: 'evw-approver', APPROVER_TOKEN, AUDIT_HMAC_KEYS: 'k1:evw-audit-key-that-is-32-chars-ok!!',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'5'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'evw-redaction-key-that-is-32-chars', EXECUTOR_ENABLED: 'false',
    RECEIPT_SIGNING_KEYS: `rk1:${(signing.privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer).toString('base64url')}`,
    RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  db = new Pool({ connectionString: testDatabaseUrl(), max: 6 });
  await resetAndMigrate(db);
  http = createApp(config, db, loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog);
  tmp = mkdtempSync(join(tmpdir(), 'pactra-evw-'));
});
afterAll(async () => { http?.stop(); if (tmp) rmSync(tmp, { recursive: true, force: true }); await db?.end(); });

/** Events that name no run: the rest of the log's activity. */
const unrelated = (n: number) => junkEvents(db, Array.from({ length: n }, () => ({ runId: null, type: 'circuit_tripped', metadata: {} })));
/** A genuine event naming the run, appended now. */
async function append(r: SeededRun, ...types: AuditEventType[]): Promise<void> {
  const c = await db.connect();
  try {
    await c.query('BEGIN');
    await batchFlush(c, types.map(eventType => ({
      actionRunId: r.id, correlationId: r.correlationId, eventType, actorId: 'evw-approver', toolName: 'test_write', payloadHash: r.hash, metadata: {},
    })), config.auditHmacKeys);
    await c.query('COMMIT');
  } finally { c.release(); }
}
interface Named { seq: number; type: string }
const named = async (r: SeededRun): Promise<Named[]> => (await db.query<Named>(
  'SELECT seq_no::int AS seq, event_type AS type FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no', [r.id])).rows;
/** From the table: the run's last proof event, and the last event naming it within the reach of that one. */
async function expectedEnd(r: SeededRun): Promise<{ proof: number; end: number }> {
  const all = await named(r);
  const proof = Math.max(...all.filter(e => PROOF_EVENT_TYPES.includes(e.type)).map(e => e.seq));
  return { proof, end: Math.max(...all.filter(e => e.seq <= proof + UNVERIFIED_REACH).map(e => e.seq)) };
}

async function exported(path: string, query: Record<string, string> = {}): Promise<EvidenceBundle> {
  const res = await request(http).get(path).query(query).set('Authorization', `Bearer ${APPROVER_TOKEN}`);
  expect({ status: res.status, error: (res.body as { error?: string }).error }).toEqual({ status: 200, error: undefined });
  verified(res.body, keyPem);
  return res.body as EvidenceBundle;
}
const single = (r: SeededRun) => exported(`/actions/${r.correlationId}/evidence`);
const ofAgent = (agent: string) => exported(`/agents/${agent}/evidence`,
  { from: new Date(Date.now() - 3600_000).toISOString(), to: new Date(Date.now() + 3600_000).toISOString() });
function verified(bundle: unknown, pem: string): void {
  const file = join(tmp, `${randomUUID()}.json`);
  const keyFile = join(tmp, `${randomUUID()}.pem`);
  writeFileSync(file, JSON.stringify(bundle));
  writeFileSync(keyFile, `# key_id: rk1\n${pem}`);
  const r = runVerifyEvidence({ bundleFile: file, keyFile, trustEmbedded: false });
  expect({ exitCode: r.exitCode, out: JSON.parse(r.output) as unknown }).toMatchObject({ exitCode: 0, out: { ok: true } });
}
const seqs = (r: EvidenceRun) => r.audit_events.map(e => e.seq_no);
const finished = (actorId: string) => seedRun(db, config, { state: 'executed', actorId, viaApproval: true });

describe.each([
  ['a single run', 1, async (_agent: string, runs: SeededRun[]) => single(runs[0]!)],
  ['an agent', 2, async (agent: string) => ofAgent(agent)],
] as const)('exporting %s three times', (kind, n, exportIt) => {
  it.each([
    ['at once', 0],
    ['later than the reach', UNVERIFIED_REACH + 1],
  ])('the windows stay, apart from events within the reach (first export %s)', async (when, wait) => {
    const agent = `evw-${kind}-${when}`.replaceAll(' ', '-');
    const runs: SeededRun[] = [];
    for (let i = 0; i < n; i++) runs.push(await finished(agent));
    await unrelated(wait);
    const bundles: EvidenceBundle[] = [];
    for (let i = 0; i < 3; i++) {
      // What each window must hold, before this export records itself.
      const ends = await Promise.all(runs.map(expectedEnd));
      const b = await exportIt(agent, runs);
      expect(b.runs.map(r => r.correlation_id)).toEqual(runs.map(r => r.correlationId));
      b.runs.forEach((r, j) => {
        expect(seqs(r).at(-1)).toBe(ends[j]!.end);
        expect(seqs(r).at(-1)! - ends[j]!.proof).toBeLessThanOrEqual(UNVERIFIED_REACH);
        // Up to the last proof event, exactly what the first export had.
        const upTo = (x: EvidenceRun) => x.audit_events.filter(e => e.seq_no <= ends[j]!.proof);
        expect(upTo(r)).toEqual(upTo(bundles[0]?.runs[j] ?? r));
        if (wait > UNVERIFIED_REACH) expect(seqs(r).at(-1)).toBe(ends[j]!.proof);
      });
      bundles.push(b);
      await unrelated(3000);
    }
    // Every export is on record, in the log.
    for (const r of runs) expect((await named(r)).filter(e => e.type === 'evidence_exported')).toHaveLength(3);
  });
});

it('a late idempotency mismatch on an old run doesn\'t stretch its window', async () => {
  const r = await finished(AGENT);
  await unrelated(3000);
  const res = await request(http).post('/actions').set('Authorization', `Bearer ${AGENT_TOKEN}`)
    .send({ idempotency_key: r.idempotencyKey, tool_name: 'test_write', payload: { x: 987654 } });
  expect(res.status).toBe(409);
  const { proof } = await expectedEnd(r);
  const late = (await named(r)).at(-1)!;
  expect(late.type).toBe('idempotency_mismatch');
  expect(late.seq).toBeGreaterThan(proof + 3000);
  for (const b of [await single(r), await ofAgent(AGENT)]) {
    expect(seqs(b.runs[0]!).at(-1)).toBe(proof);
    expect(b.runs[0]!.run_seq_nos).not.toContain(late.seq);
    // Genuine, so it isn't counted as unverified either.
    expect(b.runs[0]).not.toHaveProperty('unverified_events');
  }
});

it('270 finished runs: a second export is accepted', async () => {
  const agent = 'evw-many';
  for (let i = 0; i < 270; i++) await seedRun(db, config, { state: 'blocked', actorId: agent });
  const size = (b: EvidenceBundle) => b.runs.reduce((n, r) => n + r.audit_events.length, 0);
  const first = await ofAgent(agent);
  expect([first.runs.length, size(first)]).toEqual([270, 270 * 3]);
  const second = await ofAgent(agent);
  expect(second.runs).toHaveLength(270);
  expect(size(second)).toBeLessThanOrEqual(270 * (3 + UNVERIFIED_REACH));
});

it('receipt_write_failed and detail_viewed close to the decision are in the window, up to the reach and not past it', async () => {
  const r = await seedRun(db, config, { state: 'rejected', actorId: 'evw-close' });
  const { proof } = await expectedEnd(r);
  await append(r, 'receipt_write_failed', 'detail_viewed'); // + 1, + 2
  await unrelated(UNVERIFIED_REACH - 3);
  await append(r, 'detail_viewed', 'detail_viewed'); // + REACH, + REACH + 1
  await unrelated(3000);
  await append(r, 'receipt_write_failed');
  const got = (await single(r)).runs[0]!;
  expect(seqs(got).at(-1)).toBe(proof + UNVERIFIED_REACH);
  const late = got.run_seq_nos.filter(s => s > proof);
  expect(late).toEqual([proof + 1, proof + 2, proof + UNVERIFIED_REACH]);
  expect(got.audit_events.filter(e => late.includes(e.seq_no)).map(e => [e.event_type, e.unverified ?? false]))
    .toEqual([['receipt_write_failed', false], ['detail_viewed', false], ['detail_viewed', false]]);
});

it('a bundle written before this rule (its windows reach to the previous export) still verifies', () => {
  const old = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'evidence-bundle-old-window.json'), 'utf8')) as { public_key_pem: string; bundle: EvidenceBundle };
  for (const r of old.bundle.runs) {
    const last = r.audit_events.findLast(e => PROOF_EVENT_TYPES.includes(e.event_type) && r.run_seq_nos.includes(e.seq_no))!;
    expect(r.audit_events.at(-1)).toMatchObject({ event_type: 'evidence_exported' });
    expect(r.audit_events.at(-1)!.seq_no - last.seq_no).toBeGreaterThan(UNVERIFIED_REACH);
  }
  verified(old.bundle, old.public_key_pem);
});
