/**
 * Poison rows: no value in an audit_events (or identities, quorum_votes,
 * action_runs) row may make a reader or writer throw, and no unverified row may
 * lend its time to a genuine event.
 *
 * Threat model: the agentgate_app login, no keys.
 *  - app:   what that login can insert. Migration 026 refuses non-finite or
 *           future-dated created_at, and seq_no beyond 2^53 - 1.
 *  - owner: rows stored past every trigger (session_replication_role = replica),
 *           standing in for rows already stored before those guards existed.
 *           Readers must still cope with them.
 *
 * Covered: the audit writer (batchFlush), the executor's proof, verify-chain,
 * evidence export, receipt repair and the sweeper. The pure functions get a
 * property test in poisonRows.property.test.ts.
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import { randomUUID, generateKeyPairSync, createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { tx, waitReceipt } from './helpers/receiptSeed';
import { loadConfig, type GatewayConfig } from '../src/config';
import type { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { claimAndRun, type ExecutorConfig } from '../src/executor/worker';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { logger } from '../src/logger';
import { resetProofAlerts_TEST_ONLY } from '../src/audit/proof';
import { chainEvent } from '../src/audit/chain';
import { appendAuditEvent } from '../src/audit/writer';
import { runVerify } from '../src/cli/verify-chain';
import { createEvidenceService } from '../src/services/EvidenceService';
import { createApprovalService } from '../src/services/ApprovalService';
import { repairContext, repairMissingReceipts, resetRepairMemory_TEST_ONLY } from '../src/receipt/repair';
import { sweepExpiredApprovals } from '../src/sweeper/index';
import { canonicalize } from '../src/audit/canonical';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const AGENT = 'poison-agent';
const APPROVER = 'poison-approver';
const APP_PW = 'poison-app-pw-not-a-secret';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);
const PUB = createPublicKey(createPrivateKey({ key: PRIV, format: 'der', type: 'pkcs8' }));

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
let catalog: ToolCatalog;

function execConfig(over: Partial<ExecutorConfig> = {}): ExecutorConfig {
  return {
    payloadKeys: config.payloadKeys, auditHmacKeys: config.auditHmacKeys, redactionHmacKey: config.redactionHmacKey,
    retentionDays: config.retentionDays, circuitBreakerResetSecs: config.circuitBreakerResetSecs,
    resultRetentionHours: config.resultRetentionHours, identityMode: config.identityMode,
    approverId: config.approverId, executionWindowSecs: config.executionWindowSecs, ...over,
  };
}

function recorder(): GitHubConnector & { calls: unknown[] } {
  const calls: unknown[] = [];
  return { calls, call: async (_tool: string, payload: unknown): Promise<ConnectorResult> => { calls.push(payload); return { ok: true, data: { ok: 1 } }; } };
}

/** Runs the executor for one run only (others are skipped). */
async function execute(only: string, connector: GitHubConnector): Promise<void> {
  const { rows } = await admin.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE current_state IN ('approved', 'executing') AND id <> $1`, [only]);
  const skip = rows.map(r => r.id);
  for (let i = 0; i < 5 && await claimAndRun(admin, execConfig(), catalog, connector, skip); i++) { /* until empty */ }
}

const approvedRun = (payload: Record<string, unknown> = { q: randomUUID() }, extra: Record<string, unknown> = {}) =>
  seedRun(admin, config, { state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: APPROVER, payload, ...extra });

async function dbNow(): Promise<number> {
  const { rows } = await admin.query<{ now: Date }>('SELECT clock_timestamp() AS now');
  return rows[0]!.now.getTime();
}

async function eventTime(runId: string, type: string): Promise<number> {
  const { rows } = await admin.query<{ t: Date }>(
    'SELECT created_at AS t FROM audit_events WHERE action_run_id = $1 AND event_type = $2 ORDER BY seq_no DESC LIMIT 1', [runId, type]);
  return rows[0]!.t.getTime();
}

/** A junk row: SQL expressions for the columns that carry the poison. */
interface Poison {
  createdAt?: string;           // SQL expression
  metadata?: string;            // JSON text
  payloadRedacted?: string;     // JSON text
  hashVersion?: number;
  keyId?: string;
  eventHash?: string;
  runId?: string | null;
  eventType?: string;
}

const deep = (n: number) => `{"correlation_id":"junk","d":${'['.repeat(n)}1${']'.repeat(n)}}`;

const POISONS: Array<[string, Poison]> = [
  ['created_at = infinity', { createdAt: `'infinity'::timestamptz` }],
  ['created_at = -infinity', { createdAt: `'-infinity'::timestamptz` }],
  ['created_at past the JavaScript date range', { createdAt: `'294276-12-31 23:59:59+00'::timestamptz` }],
  ['created_at = 4713 BC', { createdAt: `'4713-01-01 00:00:00+00 BC'::timestamptz` }],
  ['created_at + 4 minutes', { createdAt: `clock_timestamp() + interval '4 minutes'` }],
  ['metadata number 1e400', { metadata: '{"correlation_id":"junk","n":1e400}' }],
  ['metadata number -1e400', { metadata: '{"correlation_id":"junk","n":-1e400}' }],
  ['metadata 10000 levels deep', { metadata: deep(10_000) }],
  ['payload_redacted 1e400', { payloadRedacted: '{"n":1e400}' }],
  ['hash_version 99', { hashVersion: 99 }],
  ['hash_version -32768 (smallint minimum)', { hashVersion: -32768 }],
  ['hash_version 32767 (smallint maximum)', { hashVersion: 32767 }],
  ['hmac_key_id __proto__', { keyId: '__proto__' }],
  ['hmac_key_id constructor', { keyId: 'constructor' }],
  ['hmac_key_id empty', { keyId: '' }],
  // (event_hash must be 64 hex characters: chk_audit_events_event_hash.) A wrong one:
  ['event_hash all zeros', { eventHash: '0'.repeat(64) }],
];

/** The values a poison row is stored with (owner: past every trigger). */
function poisonSql(p: Poison, seqExpr: string): { sql: string; params: unknown[] } {
  return {
    sql: `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
            payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
          SELECT ${seqExpr}, $1, $2, 'junk', 'junk', repeat('0', 64), $3::jsonb, $4::jsonb,
                 h.event_hash, $5, $6, ${p.createdAt ?? 'clock_timestamp()'}, $7
            FROM audit_chain_head h WHERE h.id = 1
          RETURNING seq_no`,
    params: [p.runId ?? null, p.eventType ?? 'circuit_tripped', p.payloadRedacted ?? null,
      p.metadata ?? (p.runId ? `{"correlation_id":"junk"}` : '{}'), p.eventHash ?? 'f'.repeat(64), p.keyId ?? 'k1', p.hashVersion ?? 1],
  };
}

/** owner: stores a poison row at the chain head (and moves the head to it). Returns its seq_no. */
async function storePoison(p: Poison): Promise<number> {
  return tx(admin, async c => {
    const { sql, params } = poisonSql(p, 'h.seq_no + 1');
    const { rows } = await c.query<{ seq_no: string }>(sql, params);
    const seq = Number(rows[0]!.seq_no);
    await c.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1', [seq, p.eventHash ?? 'f'.repeat(64)]);
    return seq;
  }, { bypassTriggers: true });
}

/** app: tries to store the same row (as the attacker would). Resolves to the error, or null if stored. */
async function appPoison(p: Poison): Promise<Error | null> {
  try {
    await tx(app, async c => {
      await c.query('SELECT 1 FROM audit_chain_head WHERE id = 1 FOR UPDATE');
      const { sql, params } = poisonSql(p, 'h.seq_no + 1');
      const { rows } = await c.query<{ seq_no: string }>(sql, params);
      await c.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1', [rows[0]!.seq_no, p.eventHash ?? 'f'.repeat(64)]);
    });
    return null;
  } catch (e) {
    return e as Error;
  }
}

function spyLogs() {
  const spies = [jest.spyOn(logger, 'error'), jest.spyOn(logger, 'warn')];
  const lines = () => spies.flatMap(s => s.mock.calls.map(c => c[0] as Record<string, unknown>));
  return { lines, restore: () => spies.forEach(s => s.mockRestore()) };
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = AGENT;
  process.env.AGENT_TOKEN = 'poison-agent-token-that-is-32-chars';
  process.env.APPROVER_ID = APPROVER;
  process.env.APPROVER_TOKEN = 'poison-approver-token-that-32-char!';
  process.env.AUDIT_HMAC_KEYS = 'k1:poison-test-audit-key-that-32-chars';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'9'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'poison-redaction-key-that-32-chars!';
  process.env.RECEIPT_SIGNING_KEYS = `rk1:${PRIV.toString('base64url')}`;
  process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID = 'rk1';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  config = loadConfig();
  admin = new Pool({ connectionString: DB_URL, max: 10 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
});

afterAll(async () => {
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  await app.end();
  await admin.end();
});

beforeEach(() => { resetProofAlerts_TEST_ONLY(); resetRepairMemory_TEST_ONLY(); });

describe('the database refuses poison from the app role', () => {
  it.each([
    ['created_at = infinity', `'infinity'::timestamptz`],
    ['created_at = -infinity', `'-infinity'::timestamptz`],
    ['created_at + 4 minutes', `clock_timestamp() + interval '4 minutes'`],
    ['created_at + 1 minute', `clock_timestamp() + interval '1 minute'`],
  ])('audit_events: %s', async (_n, createdAt) => {
    expect((await appPoison({ createdAt }))?.message).toMatch(/audit_events: created_at/);
  });

  it('audit_events: a seq_no beyond 2^53 - 1', async () => {
    const err = await tx(app, async c => {
      const { sql, params } = poisonSql({}, '9007199254740993');
      return c.query(sql, params).then(() => null, (e: Error) => e);
    });
    expect(err?.message).toMatch(/chk_audit_events_seq_range/);
  });

  it('audit_events: a past created_at is still accepted (tests inject past clocks; no time is taken from it)', async () => {
    expect(await appPoison({ createdAt: `clock_timestamp() - interval '1 hour'` })).toBeNull();
  });

  it('quorum_votes: a non-finite or future voted_at', async () => {
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT });
    for (const at of [`'infinity'::timestamptz`, `clock_timestamp() + interval '1 hour'`]) {
      await expect(app.query(`INSERT INTO quorum_votes (action_run_id, approver_id, payload_hash, voted_at) VALUES ($1, 'x', $2, ${at})`, [run.id, run.hash]))
        .rejects.toThrow(/quorum_votes: voted_at/);
    }
  });

  it('action_runs: a non-finite ttl_expires_at', async () => {
    await expect(app.query(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at)
       VALUES ($1, $2, 'test_read', 'read', 'a', repeat('a', 64), 'proposed', 1, 'infinity')`, [`p-${randomUUID()}`, randomUUID()],
    )).rejects.toThrow(/finite/);
  });

  it('identities: non-finite times, even for the owner', async () => {
    await expect(admin.query(`INSERT INTO identities (id, role, token_hash, created_at) VALUES ('inf-id', 'agent', $1, 'infinity')`, [Buffer.alloc(32, 1)]))
      .rejects.toThrow(/chk_identities_finite/);
  });
});

describe.each(POISONS)('a stored poison row at the chain head: %s', (_name, poison) => {
  it('the writer stamps genuine events with DB time; the executor executes a genuine run once', async () => {
    const logs = spyLogs();
    let lines: Array<Record<string, unknown>> = [];
    try {
      await storePoison(poison);
      const before = await dbNow();
      const run = await approvedRun({ q: 1 });
      const after = await dbNow();
      for (const type of ['proposed', 'escalated', 'approved']) {
        const t = await eventTime(run.id, type);
        expect(t).toBeGreaterThanOrEqual(before - 5);
        expect(t).toBeLessThanOrEqual(after + 5);
      }
      const conn = recorder();
      await execute(run.id, conn);
      expect(conn.calls).toEqual([{ q: 1 }]);
    } finally {
      lines = logs.lines();
      logs.restore();
    }
    expect(lines.some(l => l['security'] === true && (l['step'] === 'audit_neighbour_invalid' || l['step'] === 'audit_head_time_unverified'))).toBe(true);
  });
});

describe('readers', () => {
  it('verify-chain reports the first poison row (no crash)', async () => {
    const { rows } = await admin.query<{ seq_no: string }>(`SELECT min(seq_no) AS seq_no FROM audit_events WHERE actor_id = 'junk'`);
    const first = Number(rows[0]!.seq_no);
    const r = await runVerify({ databaseUrl: DB_URL, keyRing: config.auditHmacKeys, batch: 7, headFile: null });
    expect(r.exitCode).toBe(1);
    expect(JSON.parse(r.output)).toMatchObject({ ok: false, brokenAtSeq: first });
  });

  it('verify-chain reports a seq_no beyond 2^53 - 1 (no endless paging)', async () => {
    // Stored before the range CHECK existed (it is NOT VALID: such rows stay).
    const { sql, params } = poisonSql({}, '9007199254740993');
    await tx(admin, async c => {
      await c.query('ALTER TABLE audit_events DROP CONSTRAINT chk_audit_events_seq_range');
      await c.query(sql, params);
      await c.query('ALTER TABLE audit_events ADD CONSTRAINT chk_audit_events_seq_range CHECK (seq_no BETWEEN 1 AND 9007199254740991) NOT VALID');
    }, { bypassTriggers: true });
    try {
      const r = await runVerify({ databaseUrl: DB_URL, keyRing: config.auditHmacKeys, batch: 1000, headFile: null });
      expect(r.exitCode).toBe(1);
    } finally {
      await tx(admin, c => c.query('DELETE FROM audit_events WHERE seq_no = 9007199254740993'), { bypassTriggers: true });
    }
  });

  it('evidence export: poison events of the run are marked unverified; the bundle is signed and verifies', async () => {
    const run = await seedRun(admin, config, { state: 'executed', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, viaApproval: true, approvedBy: APPROVER });
    const meta = (extra: string) => `{"correlation_id":"${run.correlationId}"${extra}}`;
    const junk = [
      await storePoison({ runId: run.id, eventType: 'detail_viewed', createdAt: `'infinity'::timestamptz`, metadata: meta('') }),
      await storePoison({ runId: run.id, eventType: 'detail_viewed', metadata: meta(',"n":1e400') }),
      await storePoison({ runId: run.id, eventType: 'detail_viewed', metadata: meta(`,"d":${'['.repeat(5000)}1${']'.repeat(5000)}`) }),
      await storePoison({ runId: run.id, eventType: 'detail_viewed', createdAt: `'294276-12-31 23:59:59+00'::timestamptz`, metadata: meta('') }),
    ];
    const svc = createEvidenceService(admin, config);
    const logs = spyLogs();
    let lines: Array<Record<string, unknown>> = [];
    let bundle;
    try {
      bundle = await svc.getRunEvidence(run.correlationId, 'auditor');
    } finally {
      lines = logs.lines();
      logs.restore();
    }
    if (!bundle || typeof bundle === 'string') throw new Error(`no bundle: ${String(bundle)}`);
    const events = bundle.runs[0]!.audit_events;
    for (const seq of junk) expect(events.find(e => e.seq_no === seq)).toMatchObject({ unverified: true });
    const own = bundle.runs[0]!.run_seq_nos.filter(n => !junk.includes(n));
    expect(own.length).toBeGreaterThan(0);
    expect(events.filter(e => own.includes(e.seq_no) && e.unverified)).toEqual([]);
    expect(bundle.runs[0]!.run_seq_nos).toEqual(expect.arrayContaining(junk));
    const body = { v: bundle.v, bundle_kind: bundle.bundle_kind, exported_at: bundle.exported_at, key_id: bundle.key_id, runs: bundle.runs, embedded_keys: bundle.embedded_keys };
    expect(verify(null, Buffer.from(canonicalize(body)), PUB, Buffer.from(bundle.signature!, 'base64url'))).toBe(true);
    expect(lines.some(l => l['step'] === 'audit_event_unverified' && l['site'] === 'evidence_export')).toBe(true);
  });

  it('receipt repair: a genuine decision between poison rows is repaired, decided_at is the decision\'s DB time', async () => {
    await storePoison({ createdAt: `'infinity'::timestamptz` });
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT });
    expect(await createApprovalService(admin, config).approve({ approverId: APPROVER, correlationId: run.correlationId, bindingHash: run.hash }))
      .toMatchObject({ kind: 'approved' });
    await storePoison({ metadata: '{"n":1e400}' });
    // The receipt the approval wrote goes missing (owner): repair must sign it again.
    await tx(admin, c => c.query('DELETE FROM approval_receipts WHERE correlation_id = $1', [run.correlationId]), { bypassTriggers: true });
    const ctx = repairContext(config)!;
    for (let i = 0; i < 3; i++) await repairMissingReceipts(admin, ctx, 1000, { minAgeSeconds: 0 });
    const stored = await waitReceipt(admin, run.correlationId);
    expect(Date.parse(stored.receipt_json.decided_at)).toBe(await eventTime(run.id, 'approved'));
  });

  it('the sweeper expires a run with a poison row at the head', async () => {
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, ttlSeconds: 1 });
    await new Promise(r => setTimeout(r, 1100));
    await storePoison({ createdAt: `'infinity'::timestamptz` });
    await sweepExpiredApprovals(admin, { sweeperIntervalMs: 1000, sweeperBatchSize: 1000, executingStaleSeconds: 300, retentionDays: config.retentionDays, auditHmacKeys: config.auditHmacKeys });
    const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [run.id]);
    expect(rows[0]!.current_state).toBe('expired');
  });
});

describe('time is never taken from an unverified row (item 2)', () => {
  it('a junk head dated +4 minutes: proposal, escalation, approval and receipt carry DB time; a 60 s TTL run is still approved and executed', async () => {
    await storePoison({ createdAt: `clock_timestamp() + interval '4 minutes'` });
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, ttlSeconds: 60, payload: { q: 'ttl' } });
    await storePoison({ createdAt: `clock_timestamp() + interval '4 minutes'` });
    const svc = createApprovalService(admin, config);
    const before = await dbNow();
    expect(await svc.approve({ approverId: APPROVER, correlationId: run.correlationId, bindingHash: run.hash })).toMatchObject({ kind: 'approved' });
    const after = await dbNow();
    const approvedAt = await eventTime(run.id, 'approved');
    expect(approvedAt).toBeGreaterThanOrEqual(before - 5);
    expect(approvedAt).toBeLessThanOrEqual(after + 5);
    const receipt = await waitReceipt(admin, run.correlationId);
    expect(Date.parse(receipt.receipt_json.decided_at)).toBe(approvedAt);
    const conn = recorder();
    await execute(run.id, conn);
    expect(conn.calls).toEqual([{ q: 'ttl' }]);
  });

  it('a genuine head event dated +1 hour (a DB clock step): not followed beyond the skew bound; security alert', async () => {
    const future = new Date((await dbNow()) + 3600_000);
    await tx(admin, async c => {
      const { rows } = await c.query<{ seq_no: string; event_hash: string }>('SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE');
      const ev = chainEvent({ actionRunId: null, eventType: 'circuit_tripped', actorId: 'system', toolName: 'test_read', payloadHash: '0'.repeat(64), metadata: {} },
        { seqNo: Number(rows[0]!.seq_no), eventHash: rows[0]!.event_hash }, config.auditHmacKeys, future);
      await c.query(
        `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash, payload_redacted, metadata,
           prev_event_hash, event_hash, hmac_key_id, created_at, hash_version) VALUES ($1, NULL, $2, $3, $4, $5, NULL, $6::jsonb, $7, $8, $9, $10, $11)`,
        [ev.seqNo, ev.eventType, ev.actorId, ev.toolName, ev.payloadHash, JSON.stringify(ev.metadata), ev.prevEventHash, ev.eventHash, ev.hmacKeyId, ev.createdAt, ev.hashVersion]);
      await c.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1', [ev.seqNo, ev.eventHash]);
    }, { bypassTriggers: true });
    const logs = spyLogs();
    let lines: Array<Record<string, unknown>> = [];
    let ev;
    try {
      ev = await tx(admin, c => appendAuditEvent(c, { actionRunId: null, eventType: 'circuit_tripped', actorId: 'system', toolName: 'test_read', payloadHash: '0'.repeat(64), metadata: {} }, config.auditHmacKeys));
    } finally {
      lines = logs.lines();
      logs.restore();
    }
    expect(Date.parse(ev.createdAt)).toBeLessThan(future.getTime() - 3500_000);
    expect(lines.find(l => l['step'] === 'audit_clock_skew')).toMatchObject({ security: true });
  });

  it('a genuine head event a moment ahead (within the skew bound) is still followed: created_at never goes backwards', async () => {
    const ahead = new Date((await dbNow()) + 500);
    const prev = await tx(admin, async c => {
      const { rows } = await c.query<{ seq_no: string; event_hash: string }>('SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE');
      const e = chainEvent({ actionRunId: null, eventType: 'circuit_tripped', actorId: 'system', toolName: 'test_read', payloadHash: '0'.repeat(64), metadata: {} },
        { seqNo: Number(rows[0]!.seq_no), eventHash: rows[0]!.event_hash }, config.auditHmacKeys, ahead);
      await c.query(
        `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash, payload_redacted, metadata,
           prev_event_hash, event_hash, hmac_key_id, created_at, hash_version) VALUES ($1, NULL, $2, $3, $4, $5, NULL, $6::jsonb, $7, $8, $9, $10, $11)`,
        [e.seqNo, e.eventType, e.actorId, e.toolName, e.payloadHash, JSON.stringify(e.metadata), e.prevEventHash, e.eventHash, e.hmacKeyId, e.createdAt, e.hashVersion]);
      await c.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1', [e.seqNo, e.eventHash]);
      return e;
    });
    const next = await tx(admin, c => appendAuditEvent(c, { actionRunId: null, eventType: 'circuit_tripped', actorId: 'system', toolName: 'test_read', payloadHash: '0'.repeat(64), metadata: {} }, config.auditHmacKeys));
    expect(Date.parse(next.createdAt)).toBeGreaterThanOrEqual(Date.parse(prev.createdAt));
  });
});
