/**
 * Migration 032: size limits on what the database login can write, and reads
 * that never load an oversized row whole.
 *
 * Reproduced on 757b099: the login inserts a 50 MB audit event at the chain
 * head (events can't be deleted), and every path that reads events in batches
 * (the proposal check behind every list, the run index's follower, the audit
 * log, verify-chain, ...) loads it whole, as many times as it is read.
 *
 * After 032:
 *  - audit_events.byte_size (stored, generated) is the size of the event's
 *    variable columns; new events over AUDIT_EVENT_MAX_BYTES are refused, old
 *    ones stay (NOT VALID) and are read without their variable columns
 *    (never verified: they are junk);
 *  - every batched event read is bounded by bytes (EVENT_READ_BUDGET_BYTES);
 *  - the login-writable action_runs and quorum_votes columns are bounded too,
 *    with a documented owner repair for a genuine run's mutable column.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import request from 'supertest';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { recording, withoutSizeLimits } from './helpers/sizeLimits';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { loadCatalog } from '../src/tools/catalog';
import { checkProposals, ProposalVerdicts } from '../src/audit/proposals';
import { ChainProof, loadRunEvents } from '../src/audit/proof';
import { logger } from '../src/logger';
import { resetAuditAlerts_TEST_ONLY } from '../src/audit/alerts';
import { claimAndRun, type ExecutorConfig } from '../src/executor/worker';
import type { GitHubConnector } from '../src/connectors/types';
import {
  AUDIT_EVENT_MAX_BYTES, EVENT_READ_BUDGET_BYTES, SIZE_LIMITS,
} from '../src/db/sizeLimits';

jest.setTimeout(300_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'size-app-pw-not-a-secret';
const AGENT = 'size-agent';
const APPROVER = 'size-approver';
const AGENT_TOKEN = 'size-agent-token-that-is-32-chars!!';
const MB = 1024 * 1024;

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let tmp = '';

function loadTestConfig(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: AGENT, AGENT_TOKEN, APPROVER_ID: APPROVER,
    APPROVER_TOKEN: 'size-approver-token-that-is-32-ch!', AUDIT_HMAC_KEYS: 'k1:size-audit-key-that-is-32-chars-long',
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'size-redaction-key-that-is-32-chars', EXECUTOR_ENABLED: 'false',
  });
  try { return loadConfig(); } finally { process.env = saved; }
}

function execConfig(): ExecutorConfig {
  return {
    payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
    approverId: config.approverId, executionWindowSecs: config.executionWindowSecs,
  };
}

const connector: GitHubConnector = { call: async () => ({ ok: true, data: { ok: 1 } }) };

async function executeOnly(id: string): Promise<void> {
  const { rows } = await admin.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE current_state IN ('approved', 'executing') AND id <> $1`, [id]);
  const cat = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
  while (await claimAndRun(admin, execConfig(), cat, connector, rows.map(r => r.id))) { /* until empty */ }
}

const stateOf = async (id: string) =>
  (await admin.query<{ s: string }>('SELECT current_state AS s FROM action_runs WHERE id = $1', [id])).rows[0]?.s;

/** A JSON object of about `bytes` bytes (one long string: compresses well, as an attacker would choose). */
const big = (bytes: number) => ({ correlation_id: randomUUID(), pad: 'x'.repeat(bytes) });

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  config = loadTestConfig();
  tmp = mkdtempSync(join(tmpdir(), 'pactra-size-'));
});

afterAll(async () => {
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

async function freshDb(upTo?: string): Promise<void> {
  await app?.end();
  await resetAndMigrate(admin, upTo ? { upTo } : {});
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 2 });
}

describe('migration 032', () => {
  it('reports existing rows over each limit (table, column, count; no values) and keeps them', async () => {
    await freshDb('031');
    const [run] = await junkRuns(app, 1, { state: 'approved' });
    const marker = 'VALUE-MUST-NOT-APPEAR';
    await junkEvents(app, [{ runId: run!.id, type: 'detail_viewed', metadata: { ...big(AUDIT_EVENT_MAX_BYTES + 1000), m: marker } }]);
    await app.query(`UPDATE action_runs SET payload_key_id = $2 || repeat('k', 300) WHERE id = $1`, [run!.id, marker]);

    const notices: string[] = [];
    const c = await admin.connect();
    const onNotice = (n: { message?: string }) => { notices.push(n.message ?? ''); };
    c.on('notice', onNotice);
    try {
      await c.query('SELECT 1');
      const sql = readFileSync(join(__dirname, '../../../migrations/032_size_limits.sql'), 'utf8');
      await c.query(sql);
    } finally {
      c.off('notice', onNotice);
      c.release();
    }
    const report = notices.filter(n => n.includes('over the limit'));
    expect(report).toEqual(expect.arrayContaining([
      expect.stringMatching(/^audit_events\.byte_size: 1 row\(s\) over the limit of 16777216 bytes/),
      expect.stringMatching(/^action_runs\.payload_key_id: 1 row\(s\) over the limit of 128 bytes/),
    ]));
    expect(notices.join('\n')).not.toContain(marker);
    // NOT VALID: the rows stay; the limits hold for new writes.
    expect((await admin.query('SELECT 1 FROM audit_events WHERE byte_size > $1', [AUDIT_EVENT_MAX_BYTES])).rowCount).toBe(1);
    expect(await stateOf(run!.id)).toBe('approved');
  });

  it('every limit in the database matches the code, and is NOT VALID', async () => {
    await freshDb();
    const { rows } = await admin.query<{ conname: string; def: string; validated: boolean }>(
      `SELECT conname, pg_get_constraintdef(oid) AS def, convalidated AS validated FROM pg_constraint
        WHERE conname = ANY($1::text[]) ORDER BY conname`, [[
          'chk_action_runs_catalog_version_size', 'chk_action_runs_execution_result_size', 'chk_action_runs_key_id_size',
          'chk_action_runs_payload_size', 'chk_audit_events_byte_size', 'chk_quorum_votes_size']]);
    const defs = Object.fromEntries(rows.map(r => [r.conname, r]));
    expect(Object.keys(defs).sort()).toEqual([
      'chk_action_runs_catalog_version_size', 'chk_action_runs_execution_result_size', 'chk_action_runs_key_id_size',
      'chk_action_runs_payload_size', 'chk_audit_events_byte_size', 'chk_quorum_votes_size',
    ]);
    for (const r of rows) expect(r.validated).toBe(false);
    expect(defs['chk_audit_events_byte_size']!.def).toContain(String(SIZE_LIMITS.auditEventBytes));
    expect(defs['chk_action_runs_catalog_version_size']!.def).toContain(String(SIZE_LIMITS.catalogVersionBytes));
    expect(defs['chk_action_runs_key_id_size']!.def).toContain(String(SIZE_LIMITS.keyIdBytes));
    expect(defs['chk_action_runs_payload_size']!.def).toContain(String(SIZE_LIMITS.payloadCiphertextBytes));
    expect(defs['chk_action_runs_execution_result_size']!.def).toContain(String(SIZE_LIMITS.executionResultBytes));
    expect(defs['chk_quorum_votes_size']!.def).toContain(String(SIZE_LIMITS.approverIdBytes));
    expect(AUDIT_EVENT_MAX_BYTES).toBe(16 * MB);
    // byte_size is computed by the database, never written.
    const { rows: col } = await admin.query<{ g: string }>(
      `SELECT is_generated AS g FROM information_schema.columns WHERE table_name = 'audit_events' AND column_name = 'byte_size'`);
    expect(col[0]?.g).toBe('ALWAYS');
  });

  it('the login cannot write a value over a limit', async () => {
    await freshDb();
    const [run] = await junkRuns(app, 1, { state: 'approved' });
    await expect(junkEvents(app, [{ runId: run!.id, type: 'detail_viewed', metadata: big(AUDIT_EVENT_MAX_BYTES + 10) }]))
      .rejects.toThrow(/chk_audit_events_byte_size/);
    await expect(junkEvents(app, [{ runId: run!.id, type: 'detail_viewed', metadata: big(MB) }])).resolves.toBeUndefined();
    await expect(junkEvents(app, [{ runId: run!.id, type: 'detail_viewed', metadata: { correlation_id: run!.correlationId }, keyId: 'k'.repeat(AUDIT_EVENT_MAX_BYTES + 10) }]))
      .rejects.toThrow(/chk_audit_events_byte_size/);
    await expect(app.query(`UPDATE action_runs SET payload_key_id = repeat('k', 129) WHERE id = $1`, [run!.id]))
      .rejects.toThrow(/chk_action_runs_key_id_size/);
    await expect(app.query(`UPDATE action_runs SET result_key_id = repeat('k', 129) WHERE id = $1`, [run!.id]))
      .rejects.toThrow(/chk_action_runs_key_id_size|result_key/);
    await expect(app.query(`UPDATE action_runs SET execution_result = jsonb_build_object('p', repeat('r', $2::int)) WHERE id = $1`,
      [run!.id, SIZE_LIMITS.executionResultBytes + 10])).rejects.toThrow(/chk_action_runs_execution_result_size/);
    await expect(app.query(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state,
                                risk_tier, catalog_version, payload_encrypted)
       VALUES ($1, $1, 'create_pull_request', 'write', 'a', repeat('c', 64), 'proposed', 2, repeat('v', 129), NULL)`, [randomUUID()]))
      .rejects.toThrow(/chk_action_runs_catalog_version_size/);
    await expect(app.query(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state,
                                risk_tier, payload_encrypted)
       VALUES ($1, $1, 'create_pull_request', 'write', 'a', repeat('c', 64), 'proposed', 2, decode(repeat('00', $2::int), 'hex'))`,
      [randomUUID(), SIZE_LIMITS.payloadCiphertextBytes + 1])).rejects.toThrow(/chk_action_runs_payload_size/);
    await expect(app.query(
      `INSERT INTO quorum_votes (action_run_id, approver_id, via, payload_hash) VALUES ($1, repeat('a', 129), 'ui', repeat('c', 64))`,
      [run!.id])).rejects.toThrow(/chk_quorum_votes_size/);
  });
});

describe('reads never load an oversized old row whole', () => {
  let genuine: { id: string };
  let junkRun: { id: string; correlationId: string };

  beforeAll(async () => {
    await freshDb();
    genuine = await seedRun(admin, config, { state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER, payload: { q: 1 } });
    [junkRun] = await junkRuns(app, 1, { state: 'approved' }) as [{ id: string; correlationId: string }];
    await withoutSizeLimits(admin, async () => {
      // The junk run's first proposed event, and a proof-type event naming the genuine run: 20 MB each.
      await junkEvents(app, [
        { ...junkProposal(junkRun), metadata: { ...junkProposal(junkRun).metadata, pad: 'x'.repeat(20 * MB) } },
        { runId: genuine.id, type: 'approved', metadata: big(20 * MB) },
      ]);
    });
  });

  it('the proposal check: the junk run fails, and the 20 MB event is not loaded', async () => {
    const { db, stats } = recording(admin);
    const { verdict } = await checkProposals(db, config.auditHmacKeys, [{ id: junkRun.id, correlation_id: '' }, { id: genuine.id, correlation_id: '' }],
      { site: 'test', verdicts: new ProposalVerdicts() });
    expect(verdict.get(junkRun.id)).toBe(false);
    expect(verdict.get(genuine.id)).toBe(true);
    expect(stats.maxBytes).toBeLessThan(MB);
  });

  it("a run's proof events: the oversized one is reported as unreadable, not loaded, and only the verified ones are kept", async () => {
    const { db, stats } = recording(admin);
    resetAuditAlerts_TEST_ONLY();
    const errors = jest.spyOn(logger, 'error').mockImplementation(() => undefined);
    let events; let odd;
    try {
      events = await loadRunEvents(new ChainProof(db, config.auditHmacKeys, { step: 'test', runId: genuine.id }), genuine.id);
      odd = errors.mock.calls.map(c => c[0] as unknown as Record<string, unknown>).filter(f => f['step'] === 'audit_event_unverified');
    } finally { errors.mockRestore(); }
    expect(odd).toHaveLength(1);
    expect(odd[0]!['detail']).toMatch(/larger than the audit event size limit/);
    expect(events.map(e => e.eventType)).toEqual(['proposed', 'escalated', 'approved']);
    expect(events.every(e => e.unreadable === undefined)).toBe(true);
    expect(stats.queries).toBeGreaterThan(1);
    expect(stats.maxBytes).toBeLessThan(MB);
  });

  it('the genuine run still executes (the oversized junk event is ignored)', async () => {
    await executeOnly(genuine.id);
    expect(await stateOf(genuine.id)).toBe('executed');
  });

  it('batched reads stay within the byte budget: six 12 MB events (under the limit) need several queries', async () => {
    const runs = await junkRuns(app, 6, { state: 'pending_approval' });
    await junkEvents(app, runs.map(r => ({ ...junkProposal(r), metadata: { ...junkProposal(r).metadata, pad: 'y'.repeat(12 * MB) } })));
    const { db, stats } = recording(admin);
    const { verdict } = await checkProposals(db, config.auditHmacKeys, runs.map(r => ({ id: r.id, correlation_id: '' })),
      { site: 'test', verdicts: new ProposalVerdicts() });
    expect(runs.every(r => verdict.get(r.id) === false)).toBe(true);
    expect(stats.maxBytes).toBeLessThanOrEqual(EVENT_READ_BUDGET_BYTES + MB);
    expect(stats.totalBytes).toBeGreaterThan(70 * MB); // they were read, in parts
  });

  it('GET /audit: an oversized event is listed without its contents; a page stops at the byte budget', async () => {
    const appHttp = createApp(config, admin, loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog);
    const res = await request(appHttp).get('/audit?limit=100').set('Authorization', 'Bearer size-approver-token-that-is-32-ch!');
    appHttp.stop();
    expect(res.status).toBe(200);
    const events = res.body.events as Array<Record<string, unknown>>;
    const over = events.filter(e => e['oversized'] === true);
    expect(over.length).toBeGreaterThanOrEqual(1);
    for (const e of over) { expect(e['metadata']).toBeNull(); expect(e['payload_redacted']).toBeNull(); }
    expect(Buffer.byteLength(JSON.stringify(res.body))).toBeLessThanOrEqual(EVENT_READ_BUDGET_BYTES + MB);
    expect(res.body.next_cursor).not.toBeNull();
  });
});

describe('the largest genuine event', () => {
  it('fits under the limit with a wide margin (worst-case redaction of a 256 KiB payload)', async () => {
    await freshDb();
    // A catalog tool that accepts the most tokens per request byte: an array of single-digit numbers.
    const catPath = join(tmp, 'tools.json');
    writeFileSync(catPath, JSON.stringify({ tools: [{
      name: 'bulk_tool', actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 1,
        properties: { a: { type: 'array', maxItems: 400000, items: { type: 'number' } } } },
    }] }));
    const cat = loadCatalog(catPath).catalog;
    const appHttp = createApp(config, admin, cat);
    // The canonical payload is capped at 256 KiB (src/services/ActionService.ts): {"a":[0,0,...]}.
    const n = Math.floor((256 * 1024 - 16) / 2);
    const res = await request(appHttp).post('/actions').set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .send({ idempotency_key: randomUUID(), tool_name: 'bulk_tool', payload: { a: new Array(n).fill(0) } });
    appHttp.stop();
    expect([200, 202]).toContain(res.status); // a read tool may be allowed at once: the proposed event is written either way
    const { rows } = await admin.query<{ s: string }>(`SELECT max(byte_size) AS s FROM audit_events`);
    const largest = Number(rows[0]!.s);
    process.stdout.write(`largest genuine event: ${largest} bytes (limit ${AUDIT_EVENT_MAX_BYTES})\n`);
    expect(largest).toBeGreaterThan(MB); // the worst case was reached
    expect(largest * 4).toBeLessThanOrEqual(AUDIT_EVENT_MAX_BYTES);
  });
});

describe('owner repair of a genuine run with an oversized mutable column', () => {
  it('after repair_oversized_run_columns the run executes', async () => {
    await freshDb();
    const run = await seedRun(admin, config, { state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER, payload: { q: 7 } });
    await withoutSizeLimits(admin, async () => {
      await app.query(`UPDATE action_runs SET payload_key_id = repeat('k', 5000), execution_result = jsonb_build_object('p', repeat('r', 17000000)) WHERE id = $1`, [run.id]);
    });
    // Before the repair nothing can finish it (every update of the row is refused by the
    // checks) and the connector is never called.
    let calls = 0;
    const counting: GitHubConnector = { call: async () => { calls++; return { ok: true, data: { ok: 1 } }; } };
    const { rows: others } = await admin.query<{ id: string }>(
      `SELECT id FROM action_runs WHERE current_state IN ('approved', 'executing') AND id <> $1`, [run.id]);
    const cat = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
    for (let i = 0; i < 3; i++) await claimAndRun(admin, execConfig(), cat, counting, others.map(r => r.id)).catch(() => undefined);
    expect(calls).toBe(0);
    expect(await stateOf(run.id)).toBe('approved');
    // The agentgate_app login can't call it; the owner can.
    await expect(app.query('SELECT repair_oversized_run_columns($1, $2)', [run.id, 'k1'])).rejects.toThrow(/permission denied/);
    const { rows } = await admin.query<{ fixed: string[] }>('SELECT repair_oversized_run_columns($1, $2) AS fixed', [run.id, 'k1']);
    expect(rows[0]!.fixed.sort()).toEqual(['execution_result', 'payload_key_id']);
    // Nothing left over a limit: the constraints validate for this row.
    const { rows: left } = await admin.query('SELECT 1 FROM action_runs WHERE id = $1 AND (octet_length(payload_key_id) > 128 OR execution_result IS NOT NULL)', [run.id]);
    expect(left).toHaveLength(0);
    await executeOnly(run.id);
    expect(await stateOf(run.id)).toBe('executed');
  });

  it('a run with nothing oversized is left alone', async () => {
    const run = await seedRun(admin, config, { state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER, payload: { q: 8 } });
    const { rows } = await admin.query<{ fixed: string[] }>('SELECT repair_oversized_run_columns($1, NULL) AS fixed', [run.id]);
    expect(rows[0]!.fixed).toEqual([]);
  });
});
