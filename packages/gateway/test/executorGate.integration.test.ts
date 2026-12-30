/**
 * The executor's gate (src/executor/worker.ts + src/audit/proof.ts), in process.
 *
 * Immediately before any connector call the executor proves, on the claim
 * transaction's own client with the row locked, that this exact run was
 * authorised by the HMAC-verified audit chain, and calls the connector only
 * with the proven values. Every refusal: no call, a failed state with an
 * audited reason, and a log line.
 *
 * Access levels used, from weakest:
 *  - app:   the agentgate_app login (throwaway test password), no keys.
 *  - owner: past the table triggers (superuser, session_replication_role =
 *           replica) but without any key. Used to show the proof itself catches
 *           what the triggers would otherwise stop first.
 */
import { Pool } from 'pg';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';
import { seedRun } from './helpers/seedRuns';
import { insertRawEvent, createIdentity, disableIdentity } from './helpers/receiptSeed';
import { loadConfig, type GatewayConfig } from '../src/config';
import type { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { claimAndRun, type ExecutorConfig } from '../src/executor/worker';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { ReasonCode } from '../src/errors/codes';
import { logger } from '../src/logger';
import { resetProofAlerts_TEST_ONLY } from '../src/audit/proof';
import type { Clock } from '../src/clock';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
const AGENT = 'gate-agent';
const APPROVER = 'gate-approver';
const APP_PW = 'gate-app-pw-not-a-secret';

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

function recorder(): GitHubConnector & { calls: Array<{ tool: string; payload: unknown }> } {
  const calls: Array<{ tool: string; payload: unknown }> = [];
  return {
    calls,
    call: jest.fn(async (tool: string, payload: unknown): Promise<ConnectorResult> => {
      calls.push({ tool, payload });
      return { ok: true, data: { ok: 1 } };
    }),
  };
}

const minutesAgo = (m: number): Clock => ({ now: () => new Date(Date.now() - m * 60_000) });

async function approvedRun(opts: { clock?: Clock; payload?: Record<string, unknown> } = {}) {
  return seedRun(admin, config, {
    state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1,
    actorId: AGENT, approvedBy: APPROVER, payload: opts.payload ?? { q: Math.floor(Math.random() * 1e6) },
    ...(opts.clock ? { clock: opts.clock } : {}),
  });
}

/** Runs the executor until it finds nothing; only `only` is eligible (everything else is skipped). */
async function execute(only: string, connector: GitHubConnector, cfg: ExecutorConfig = execConfig(), pool: Pool = admin): Promise<void> {
  const { rows } = await admin.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE current_state IN ('approved', 'executing') AND id <> $1`, [only]);
  const skip = rows.map(r => r.id);
  while (await claimAndRun(pool, cfg, catalog, connector, skip)) { /* until empty */ }
}

async function stateOf(id: string): Promise<{ state: string; reason: string | null; check: string | null }> {
  const { rows } = await admin.query<{ state: string; reason: string | null; check: string | null }>(
    `SELECT ar.current_state AS state,
            (SELECT metadata->>'reason' FROM audit_events WHERE action_run_id = ar.id AND metadata ? 'to' ORDER BY seq_no DESC LIMIT 1) AS reason,
            (SELECT metadata->>'check'  FROM audit_events WHERE action_run_id = ar.id AND metadata ? 'to' ORDER BY seq_no DESC LIMIT 1) AS check
       FROM action_runs ar WHERE ar.id = $1`, [id]);
  return rows[0]!;
}

async function claimsOf(id: string): Promise<number> {
  const { rows } = await admin.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM audit_events WHERE action_run_id = $1 AND event_type = 'execution_claimed'`, [id]);
  return rows[0]!.n;
}

function spyLogs() {
  const error = jest.spyOn(logger, 'error');
  const warn = jest.spyOn(logger, 'warn');
  const lines = () => [...error.mock.calls, ...warn.mock.calls].map(c => c[0] as Record<string, unknown>);
  // Read the lines before restore(): mockRestore() clears the recorded calls.
  return { lines, restore: () => { error.mockRestore(); warn.mockRestore(); } };
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = AGENT;
  process.env.AGENT_TOKEN = 'gate-agent-token-that-is-32-chars!';
  process.env.APPROVER_ID = APPROVER;
  process.env.APPROVER_TOKEN = 'gate-approver-token-that-32-chars!';
  process.env.AUDIT_HMAC_KEYS = 'k1:gate-test-audit-key-that-32-chars!';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'c'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'gate-redaction-key-that-is-32-ch!';
  process.env.EXECUTOR_ENABLED = 'false';
  delete process.env.IDENTITY_TABLE_MODE;
  delete process.env.RECEIPT_SIGNING_KEYS;
  delete process.env.RECEIPT_SIGNING_ACTIVE_KEY_ID;
  delete process.env.EXECUTION_WINDOW_SECONDS;
  config = loadConfig();
  admin = new Pool({ connectionString: DB_URL, max: 10 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  catalog = loadCatalog(join(__dirname, 'fixtures', 'tools.json')).catalog;
});

afterAll(async () => {
  await app.end();
  await admin.end();
});

beforeEach(() => resetProofAlerts_TEST_ONLY());

describe('genuine runs execute once, with the proven values', () => {
  it('an approval: one call with the decrypted payload, one execution_claimed event naming the approval', async () => {
    const run = await approvedRun({ payload: { q: 7 } });
    const conn = recorder();
    await execute(run.id, conn);
    expect(conn.calls).toEqual([{ tool: 'test_read', payload: { q: 7 } }]);
    expect((await stateOf(run.id)).state).toBe('executed');
    const { rows } = await admin.query<{ metadata: Record<string, unknown> }>(
      `SELECT metadata FROM audit_events WHERE action_run_id = $1 AND event_type = 'execution_claimed'`, [run.id]);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.metadata).toMatchObject({ authorisation: 'approval', correlation_id: run.correlationId, claimed_at: expect.any(String) });
    const { rows: ap } = await admin.query<{ seq_no: string }>(
      `SELECT seq_no FROM audit_events WHERE action_run_id = $1 AND event_type = 'approved'`, [run.id]);
    expect(rows[0]!.metadata['authorised_by_seq']).toBe(Number(ap[0]!.seq_no));
  });

  it('a policy auto-allow (unclaimed executing): one call, one claim', async () => {
    const run = await seedRun(admin, config, { state: 'executing', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, payload: { q: 8 } });
    const conn = recorder();
    await execute(run.id, conn);
    expect(conn.calls).toEqual([{ tool: 'test_read', payload: { q: 8 } }]);
    expect(await claimsOf(run.id)).toBe(1);
  });

  it('two executors racing for the same run: one connector call, one execution_claimed event', async () => {
    const run = await approvedRun();
    const conn = recorder();
    const other = new Pool({ connectionString: DB_URL, max: 4 });
    try {
      await Promise.all([execute(run.id, conn), execute(run.id, conn, execConfig(), other), execute(run.id, conn)]);
    } finally {
      await other.end();
    }
    expect(conn.calls).toHaveLength(1);
    expect(await claimsOf(run.id)).toBe(1);
    expect((await stateOf(run.id)).state).toBe('executed');
  });
});

describe('refused: no call, failed with an audited reason, a security log', () => {
  async function expectRefused(id: string, check: string, reason: ReasonCode = ReasonCode.AUDIT_PROOF_FAILED, cfg?: ExecutorConfig, claims = 0) {
    const conn = recorder();
    const logs = spyLogs();
    let lines: Array<Record<string, unknown>>;
    try {
      await execute(id, conn, cfg);
    } finally {
      lines = logs.lines();
      logs.restore();
    }
    expect(conn.calls).toEqual([]);
    expect(await stateOf(id)).toMatchObject({ state: 'failed', reason, check });
    expect(await claimsOf(id)).toBe(claims);
    return lines;
  }

  it('app: a pending run UPDATEd to approved (hole 1)', async () => {
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT });
    await app.query(`UPDATE action_runs SET current_state = 'approved', approved_by = $2 WHERE id = $1`, [run.id, APPROVER]);
    const lines = await expectRefused(run.id, 'not_authorised');
    expect(lines.find(l => l['step'] === 'executor_proof_refused')).toMatchObject({ security: true, runId: run.id, correlationId: run.correlationId, check: 'not_authorised' });
  });

  it('app: a run the role inserted itself and moved to executing (no proposal in the chain): no call, skipped, nothing written', async () => {
    const { rows } = await app.query<{ id: string }>(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at)
       VALUES ($1, $2, 'test_read', 'read', $3, repeat('a', 64), 'proposed', 1, clock_timestamp() + interval '5 minutes') RETURNING id`,
      [`forged-${randomUUID()}`, randomUUID(), AGENT]);
    const id = rows[0]!.id;
    await app.query(`UPDATE action_runs SET current_state = 'executing' WHERE id = $1`, [id]);
    // Migration 029: a run with no verified proposed event was never the gateway's. The executor
    // skips it without writing anything (1ddc867: failed it, one audit event per junk run per
    // flood), and reports it; recover-runs removes it.
    const conn = recorder();
    const logs = spyLogs();
    let lines: Array<Record<string, unknown>>;
    try { await execute(id, conn); } finally { lines = logs.lines(); logs.restore(); }
    expect(conn.calls).toEqual([]);
    expect((await stateOf(id)).state).toBe('executing');
    const { rows: ev } = await admin.query<{ n: number }>('SELECT count(*)::int AS n FROM audit_events WHERE action_run_id = $1', [id]);
    expect(ev[0]!.n).toBe(0);
    expect(lines.find(l => l['step'] === 'run_unverified_skipped' && (l['runIds'] as string[]).includes(id)))
      .toMatchObject({ security: true });
  });

  it('app: a fake approved event (no audit key) next to a pending run', async () => {
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT });
    await insertRawEvent(app, { runId: run.id, type: 'approved', actor: APPROVER, tool: 'test_read', payloadHash: run.hash,
      metadata: { from: 'pending_approval', to: 'approved', reason: null, correlation_id: run.correlationId }, createdAt: new Date() });
    await app.query(`UPDATE action_runs SET current_state = 'approved', approved_by = $2 WHERE id = $1`, [run.id, APPROVER]);
    const lines = await expectRefused(run.id, 'not_authorised');
    expect(lines.some(l => l['step'] === 'audit_event_unverified' && l['security'] === true)).toBe(true);
  });

  it('app: a junk execution_claimed row doesn\'t block the run (migration 028), and it never executes twice', async () => {
    const run = await approvedRun();
    await insertRawEvent(app, { runId: run.id, type: 'execution_claimed', actor: AGENT, tool: 'test_read', payloadHash: run.hash,
      metadata: { correlation_id: run.correlationId }, createdAt: new Date() });
    const conn = recorder();
    await execute(run.id, conn);
    // 7986c58: no call, failed (replay) — a per-run denial of service that outlived the attacker.
    expect(conn.calls).toHaveLength(1);
    expect((await stateOf(run.id))?.state).toBe('executed');
    // The genuine claim (verified) is now there: put back to approved, the run is a replay.
    await adminSeed(admin, `UPDATE action_runs SET current_state = 'approved', execution_claimed_at = NULL, terminal_at = NULL,
      retention_delete_at = NULL, result_encrypted = NULL, result_key_id = NULL, result_expires_at = NULL, result_too_large = false WHERE id = $1`, [run.id]);
    await expectRefused(run.id, 'replay', ReasonCode.AUDIT_PROOF_FAILED, undefined, 2); // the junk claim and the one genuine claim
  });

  it('owner: an executed run put back to approved is a replay', async () => {
    const run = await approvedRun();
    await execute(run.id, recorder());
    // Everything the row says about the execution, gone; only the chain remembers it.
    await adminSeed(admin, `UPDATE action_runs SET current_state = 'approved', execution_claimed_at = NULL, terminal_at = NULL,
      retention_delete_at = NULL, result_encrypted = NULL, result_key_id = NULL, result_expires_at = NULL, result_too_large = false WHERE id = $1`, [run.id]);
    await expectRefused(run.id, 'replay', ReasonCode.AUDIT_PROOF_FAILED, undefined, 1); // still the one claim
  });

  it('owner: correlation_id changed on the row', async () => {
    const run = await approvedRun();
    await adminSeed(admin, `UPDATE action_runs SET correlation_id = $2 WHERE id = $1`, [run.id, randomUUID()]);
    await expectRefused(run.id, 'correlation_id');
  });

  it.each([
    ['tool name', { tool_name: 'test_write' }, 'tool_name'],
    ['payload hash', { payload_hash: 'b'.repeat(64) }, 'payload_hash'],
    ['proposer', { actor_id: 'someone-else' }, 'proposed_event'],
    ['idempotency key', { idempotency_key: 'other-key' }, 'proposed_event'],
    ['catalog version', { catalog_version: 'cat-evil' }, 'catalog_version'],
    ['TTL', { ttl_expires_at: new Date(Date.now() + 86_400_000) }, 'ttl'],
    ['quorum threshold', { quorum_threshold: 2 }, 'quorum_threshold'],
    ['approver', { approved_by: 'someone-else' }, 'decision'],
  ] as const)('owner: %s changed on the row', async (_name, set, check) => {
    const run = await approvedRun();
    const cols = Object.keys(set);
    await adminSeed(admin, `UPDATE action_runs SET ${cols.map((k, i) => `${k} = $${i + 2}`).join(', ')} WHERE id = $1`,
      [run.id, ...cols.map(k => (set as Record<string, unknown>)[k])]);
    await expectRefused(run.id, check);
  });

  it('owner: another run\'s ciphertext: the payload does not decrypt for the proven run', async () => {
    const victim = await approvedRun({ payload: { q: 1 } });
    const donor = await approvedRun({ payload: { q: 2 } });
    await adminSeed(admin, `UPDATE action_runs SET payload_encrypted = $2 WHERE id = $1`, [victim.id, donor.ciphertext]);
    const conn = recorder();
    await execute(victim.id, conn);
    expect(conn.calls).toEqual([]);
    expect(await stateOf(victim.id)).toMatchObject({ state: 'failed', reason: ReasonCode.PAYLOAD_HASH_MISMATCH });
  });

  it('an approval older than the execution window (DB time from the approval event)', async () => {
    const run = await approvedRun({ clock: minutesAgo(20) }); // default window: 900 s
    const lines = await expectRefused(run.id, 'execution_window', ReasonCode.EXECUTION_WINDOW_EXPIRED);
    expect(lines.find(l => l['step'] === 'executor_window_expired')).toMatchObject({ runId: run.id, correlationId: run.correlationId });
  });

  it('an auto-allowed run left unclaimed for 3 days (DB time from the HMAC\'d executing event)', async () => {
    const run = await seedRun(admin, config, { state: 'executing', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, clock: minutesAgo(3 * 24 * 60) });
    // The row's own times say nothing (the app role can set updated_at): only the event counts.
    await app.query('UPDATE action_runs SET updated_at = clock_timestamp() WHERE id = $1', [run.id]);
    const lines = await expectRefused(run.id, 'execution_window', ReasonCode.EXECUTION_WINDOW_EXPIRED);
    expect(lines.find(l => l['step'] === 'executor_window_expired')).toMatchObject({ runId: run.id });
  });

  it('an auto-allowed run inside the window still executes', async () => {
    const run = await seedRun(admin, config, { state: 'executing', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, clock: minutesAgo(5), payload: { q: 'auto5' } });
    const conn = recorder();
    await execute(run.id, conn);
    expect(conn.calls).toEqual([{ tool: 'test_read', payload: { q: 'auto5' } }]);
  });

  it('the same approval executes with a longer window', async () => {
    const run = await approvedRun({ clock: minutesAgo(20) });
    const conn = recorder();
    await execute(run.id, conn, execConfig({ executionWindowSecs: 3600 }));
    expect(conn.calls).toHaveLength(1);
  });

  it('an approval by someone other than the configured approver (env mode)', async () => {
    const run = await approvedRun();
    await expectRefused(run.id, 'approver_not_allowed', ReasonCode.AUDIT_PROOF_FAILED, execConfig({ approverId: 'another-approver' }));
  });

  it('legacy: an approval from before correlation binding (migration 026) is not executed', async () => {
    const run = await approvedRun();
    await admin.query('UPDATE audit_binding_cutoff SET seq_no = (SELECT seq_no FROM audit_chain_head WHERE id = 1) WHERE id = 1');
    try {
      await expectRefused(run.id, 'legacy');
    } finally {
      await admin.query('UPDATE audit_binding_cutoff SET seq_no = 0 WHERE id = 1');
    }
  });
});

describe('db identity mode: approvers', () => {
  const db = () => execConfig({ identityMode: 'db' });
  const approvedBy = (who: string, payload: Record<string, unknown>) => seedRun(admin, config, {
    state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: who, payload,
  });

  async function refusedInDbMode(id: string): Promise<void> {
    const conn = recorder();
    await execute(id, conn, db());
    expect(conn.calls).toEqual([]);
    expect(await stateOf(id)).toMatchObject({ state: 'failed', reason: ReasonCode.AUDIT_PROOF_FAILED, check: 'approver_not_allowed' });
  }

  it('an active approver identity: executed', async () => {
    await createIdentity(admin, config, 'db-appr-active');
    const run = await approvedBy('db-appr-active', { q: 'db1' });
    const conn = recorder();
    await execute(run.id, conn, db());
    expect(conn.calls).toEqual([{ tool: 'test_read', payload: { q: 'db1' } }]);
  });

  it('refused: the approver was disabled after approving (verified identity_disabled event)', async () => {
    await createIdentity(admin, config, 'db-appr-later-disabled');
    const run = await approvedBy('db-appr-later-disabled', { q: 'db2' });
    await disableIdentity(admin, config, 'db-appr-later-disabled');
    await refusedInDbMode(run.id);
  });

  it('refused: the identities row says disabled (the gateway role cannot write it), even without an event', async () => {
    await createIdentity(admin, config, 'db-appr-row-disabled');
    const run = await approvedBy('db-appr-row-disabled', { q: 'db3' });
    await admin.query('UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1', ['db-appr-row-disabled']);
    await refusedInDbMode(run.id);
  });

  it('refused: an approver with no verified identity_created event', async () => {
    const run = await approvedBy('db-appr-never-created', { q: 'db4' });
    await refusedInDbMode(run.id);
  });

  it('a junk (unverified) identity_disabled event for an active approver is ignored: executed', async () => {
    await createIdentity(admin, config, 'db-appr-junk-disabled');
    const run = await approvedBy('db-appr-junk-disabled', { q: 'db5' });
    await insertRawEvent(app, { runId: null, type: 'identity_disabled', actor: 'db-appr-junk-disabled', tool: 'manage-identity',
      payloadHash: '0'.repeat(64), metadata: { identity_id: 'db-appr-junk-disabled', role: 'approver' }, createdAt: new Date() });
    const conn = recorder();
    await execute(run.id, conn, db());
    expect(conn.calls).toEqual([{ tool: 'test_read', payload: { q: 'db5' } }]);
  });
});

describe('junk next to a genuine approval: an alert, never a refusal', () => {
  it('junk rows right before and right after the approval event: executed once, both reported', async () => {
    const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, payload: { q: 3 } });
    const junk = (n: string) => insertRawEvent(app, { runId: randomUUID(), type: 'detail_viewed', actor: n, tool: 'junk',
      payloadHash: '0'.repeat(64), metadata: { correlation_id: n }, createdAt: new Date() });
    const before = await junk('junk-before');
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      const { applyEventTx } = await import('../src/state-machine/repository');
      const r = await applyEventTx(c, run.id, { type: 'approve', approverId: APPROVER, payloadHash: run.hash }, config);
      expect(r).toMatchObject({ ok: true, state: 'approved' });
      await c.query('COMMIT');
    } finally {
      c.release();
    }
    const after = await junk('junk-after');
    const conn = recorder();
    const logs = spyLogs();
    let lines: Array<Record<string, unknown>>;
    try {
      await execute(run.id, conn);
    } finally {
      lines = logs.lines();
      logs.restore();
    }
    expect(conn.calls).toEqual([{ tool: 'test_read', payload: { q: 3 } }]);
    expect(await claimsOf(run.id)).toBe(1);
    const alerts = lines.filter(l => l['step'] === 'audit_neighbour_invalid');
    expect(alerts.map(a => a['seqNo'])).toEqual(expect.arrayContaining([before, after]));
    expect(alerts.every(a => a['security'] === true)).toBe(true);
  });
});
