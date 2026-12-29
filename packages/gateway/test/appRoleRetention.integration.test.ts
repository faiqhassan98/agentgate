/**
 * Hole 2, with only the agentgate_app login (no key of any kind):
 *
 *   an approved run → executing → executed with retention_delete_at = now + 1 s,
 *   DELETE it one second later, re-INSERT the same row under a new
 *   correlation_id. Receipt repair then signs a second receipt for the same
 *   audit event, naming the new correlation_id.
 *
 * Each attack step is attempted as the app role; whichever the database
 * refuses is recorded. Whatever got through, repair must not sign a second
 * receipt for the decision.
 */
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { loadConfig, type GatewayConfig } from '../src/config';
import { repairContext, repairMissingReceipts, resetRepairMemory_TEST_ONLY } from '../src/receipt/repair';
import { decide, seedProposal, waitReceipt } from './helpers/receiptSeed';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'retention-app-pw-not-a-secret';
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const PRIV = Buffer.from(privateKey as unknown as ArrayBuffer);

let admin: Pool;
let app: Pool;
let config: GatewayConfig;

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'agent-seed', AGENT_TOKEN: 'retention-agent-token-that-is-32-chars',
    APPROVER_ID: 'appr-a', APPROVER_TOKEN: 'retention-approver-token-that-32-chars',
    AUDIT_HMAC_KEYS: 'k1:retention-audit-key-that-is-32-chars!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'b'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    REDACTION_HMAC_KEY: 'retention-redaction-key-32-chars-min!', EXECUTOR_ENABLED: 'false',
    RECEIPT_SIGNING_KEYS: `rk1:${PRIV.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
  });
  delete process.env.IDENTITY_TABLE_MODE;
  try { config = loadConfig(); config.catalogVersion = 'cat-v1'; } finally { process.env = saved; }
});

afterAll(async () => {
  await app?.end();
  await admin?.end();
});

async function attempt(sql: string, params: unknown[] = []): Promise<string | null> {
  try { await app.query(sql, params); return null; } catch (e) { return (e as Error).message; }
}

describe('hole 2: delete and re-create a decided run under a new correlation_id', () => {
  it('repair never signs a second receipt for one decision; the app role is stopped at the first step', async () => {
    const run = await seedProposal(app, config);
    await decide(app, config, run, 'approve', ['appr-a']);
    const normal = await waitReceipt(admin, run.correlationId);
    const decisionSeq = normal.receipt_json.audit_seq_no;

    const { rows } = await app.query<Record<string, unknown>>('SELECT * FROM action_runs WHERE id = $1', [run.id]);
    const r = rows[0]!;
    const newCorrelation = randomUUID();
    const steps: Record<string, string | null> = {};
    steps['approved → executing'] = await attempt(
      `UPDATE action_runs SET current_state = 'executing' WHERE id = $1`, [run.id]);
    steps['executed, retention now + 1 s'] = await attempt(
      `UPDATE action_runs SET current_state = 'executed', retention_delete_at = clock_timestamp() + interval '1 second' WHERE id = $1`, [run.id]);
    await new Promise(res => setTimeout(res, 1_200));
    steps['delete'] = await attempt('DELETE FROM action_runs WHERE id = $1', [run.id]);
    steps['re-insert, new correlation_id'] = await attempt(
      `INSERT INTO action_runs (id, idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash,
         payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, quorum_threshold, approved_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, 'approved', $9, $10, $11, $12, $13)`,
      [r['id'], r['idempotency_key'], newCorrelation, r['tool_name'], r['action_class'], r['actor_id'], r['payload_hash'],
        r['payload_key_id'], r['risk_tier'], r['ttl_expires_at'], r['catalog_version'], r['quorum_threshold'], r['approved_by']]);

    resetRepairMemory_TEST_ONLY();
    await repairMissingReceipts(app, repairContext(config), 100, { minAgeSeconds: 0 });

    const { rows: receipts } = await admin.query<{ correlation_id: string }>(
      `SELECT correlation_id FROM approval_receipts WHERE (receipt_json->>'audit_seq_no')::bigint = $1`, [decisionSeq]);
    expect(receipts.map(x => x.correlation_id)).toEqual([run.correlationId]);
    // The database stops it at the retention step: shorter than the minimum.
    expect(steps['executed, retention now + 1 s']).toMatch(/retention/);
    expect(steps['delete']).not.toBeNull();
    expect(steps['re-insert, new correlation_id']).not.toBeNull();
  });
});
