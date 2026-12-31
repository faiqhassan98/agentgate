/**
 * Migration 027: any number of receipt rows may name a decision (a junk row the
 * database login inserts can no longer take a genuine receipt's only slot). The
 * gateway decides which one counts by its signature (src/receipt/repair.ts,
 * findReceipt). What 026 tied each row to stays: the decision event must exist
 * with the same type, hash and correlation_id, and rows can't be changed or
 * removed.
 */
import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { resetAndMigrate, applyMigration, addPre032ByteSize, dropPre032ByteSize } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { join } from 'node:path';
import { startGateway } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';

const DB_URL = testDatabaseUrl();
const APP_PW = 'mig027-app-pw-not-a-secret';

let admin: Pool;
let app: Pool;
let config: GatewayConfig;

beforeAll(async () => {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'm27-agent', AGENT_TOKEN: 'm27-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'm27-approver', APPROVER_TOKEN: 'm27-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: 'k1:m27-test-audit-key-that-32-chars!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'e'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'm27-redaction-key-that-is-32-ch!!',
  });
  try { config = loadConfig(); } finally { process.env = saved; }
  admin = new Pool({ connectionString: DB_URL, max: 4 });
});

afterAll(async () => {
  await app?.end();
  await admin?.end();
});

function gatewayEnv(): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: join(__dirname, '..', 'config', 'tools.json'),
    AGENT_ID: 'm27-agent', AGENT_TOKEN: 'm27-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'm27-approver', APPROVER_TOKEN: 'm27-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: 'k1:m27-test-audit-key-that-32-chars!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'e'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'm27-redaction-key-that-is-32-ch!!', EXECUTOR_ENABLED: 'false',
  };
}

async function decisionOf(runId: string): Promise<{ seq: number; hash: string }> {
  const { rows } = await admin.query<{ seq_no: string; event_hash: string }>(
    `SELECT seq_no, event_hash FROM audit_events WHERE action_run_id = $1 AND event_type = 'approved'`, [runId]);
  return { seq: Number(rows[0]!.seq_no), hash: rows[0]!.event_hash };
}

function insertReceipt(pool: Pool, correlationId: string, d: { seq: number; hash: string }, signature: string) {
  const json = { correlation_id: correlationId, decision: 'approved', key_id: 'r1', audit_seq_no: d.seq, audit_event_hash: d.hash };
  return pool.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id) VALUES ($1, 'approved', $2::jsonb, $3, 'r1')`,
    [correlationId, JSON.stringify(json), signature]);
}

it('upgrade from 026: existing receipts are kept; afterwards a decision can have several rows, each still tied to it', async () => {
  await resetAndMigrate(admin, { upTo: '026' });
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 2 });
  // Today's seed code reads byte_size (032): a test-only copy of that column while seeding at 026.
  await addPre032ByteSize(admin);

  const seed = () => seedRun(admin, config, {
    state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: 'm27-agent', idempotencyKey: `m27-${randomUUID()}`,
  });
  const a = await seed();
  const b = await seed();
  const da = await decisionOf(a.id);
  await insertReceipt(app, a.correlationId, da, 'genuine-before-027');
  // 026: the one slot is taken.
  await expect(insertReceipt(app, a.correlationId, da, 'second')).rejects.toMatchObject({ code: '23505' });
  // Removed before the real upgrade: from here the database is the 026 schema with 026's data.
  await dropPre032ByteSize(admin);
  // A gateway with this change refuses to start on the old schema.
  await expect(startGateway('m27-old', gatewayEnv())).rejects.toThrow(/exited during start \(1\).*migration 027/);

  await applyMigration(admin, '027');
  // This gateway also needs 028 (keyed receipt slots); 028 keeps the rows (test/migration028).
  await applyMigration(admin, '028');
  // ...and 029 (the audit key registry; startGateway registers the ring's ids as the owner) and 030.
  await applyMigration(admin, '029');
  await applyMigration(admin, '030');
  await applyMigration(admin, '031');
  // ...and 032 (size limits: byte_size added over the rows written at 026).
  await applyMigration(admin, '032');
  const gw = await startGateway('m27-new', gatewayEnv());
  await gw.stop('SIGTERM');

  const { rows: kept } = await admin.query<{ id: string; signature: string }>(
    'SELECT id, signature FROM approval_receipts WHERE correlation_id = $1', [a.correlationId]);
  expect(kept).toEqual([{ id: expect.any(String), signature: 'genuine-before-027' }]);

  // A second (and third) row for the same decision: accepted, in insertion order.
  await insertReceipt(app, a.correlationId, da, 'junk-1');
  await insertReceipt(app, a.correlationId, da, 'junk-2');
  const { rows: all } = await admin.query<{ id: string; signature: string }>(
    'SELECT id, signature FROM approval_receipts WHERE decision_seq_no = $1 ORDER BY id', [da.seq]);
  expect(all.map(r => r.signature)).toEqual(['genuine-before-027', 'junk-1', 'junk-2']);

  // Still only for that decision event of that run, and still immutable.
  await expect(insertReceipt(app, b.correlationId, da, 'other-run')).rejects.toThrow(/for another correlation_id/);
  await expect(insertReceipt(app, a.correlationId, { seq: da.seq, hash: 'f'.repeat(64) }, 'wrong-hash')).rejects.toThrow();
  await expect(app.query('DELETE FROM approval_receipts WHERE correlation_id = $1', [a.correlationId])).rejects.toThrow();
  await expect(app.query(`UPDATE approval_receipts SET signature = 'x' WHERE correlation_id = $1`, [a.correlationId])).rejects.toThrow();
  // The id is the database's, never the caller's.
  await expect(app.query(
    `INSERT INTO approval_receipts (id, correlation_id, decision, receipt_json, signature, key_id) VALUES (1, $1, 'approved', '{}'::jsonb, 's', 'r1')`,
    [a.correlationId])).rejects.toThrow();
});
