/**
 * recover-runs (src/cli/recover-runs.ts) against a real database: the owner-run
 * recovery that removes junk runs the gateway's database login left in working
 * states, with their junk receipts.
 *
 * Threat model: the attacker had the agentgate_app login and no key. Each junk
 * run here also has a 'proposed' event under a made-up key id, a junk decision
 * event and a junk receipt for that decision, so nothing the login can add
 * makes a junk run look protected. Genuine runs (including one whose row the
 * login moved to a state its audit events don't reach) must all survive.
 */
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';
import { loadConfig, type GatewayConfig } from '../src/config';
import { CATALOG_VERSION, createIdentity, decide, receiptOf, seedProposal } from './helpers/receiptSeed';
import { junkEvents, junkProposal, junkRuns, type JunkRun } from './helpers/junk';
import { recoverRuns, RecoverRefused } from '../src/cli/recover-runs';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'recover-app-pw-not-a-secret';

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
const genuine: Record<string, { id: string; correlationId: string }> = {};
let junk: JunkRun[] = [];
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const RECEIPT_KEY = Buffer.from(privateKey as unknown as ArrayBuffer).toString('base64url');

function configFor(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: 'recover-token-pepper-32-chars-min!!',
    AUDIT_HMAC_KEYS: 'k1:recover-audit-key-that-is-32-chars!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'6'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: 'recover-redaction-key-32-chars-min!!',
    EXECUTOR_ENABLED: 'false',
    RECEIPT_SIGNING_KEYS: `rk1:${RECEIPT_KEY}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
  });
  for (const k of ['AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN']) delete process.env[k];
  try {
    const c = loadConfig();
    c.catalogVersion = CATALOG_VERSION;
    return c;
  } finally { process.env = saved; }
}

async function count(sql: string, params: unknown[] = []): Promise<number> {
  const { rows } = await admin.query<{ n: string }>(sql, params);
  return Number(rows[0]!.n);
}
const junkLeft = () => count('SELECT count(*) AS n FROM action_runs WHERE id = ANY($1::uuid[])', [junk.map(r => r.id)]);
const junkReceipts = () => count('SELECT count(*) AS n FROM approval_receipts WHERE correlation_id = ANY($1::text[])', [junk.map(r => r.correlationId)]);
const genuineLeft = () => count('SELECT count(*) AS n FROM action_runs WHERE id = ANY($1::uuid[])', [Object.values(genuine).map(r => r.id)]);

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`INSERT INTO audit_key_registry (key_id) VALUES ('k1')`);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
  config = configFor();
  await createIdentity(admin, config, 'appr-a', 'approver');
  await createIdentity(admin, config, 'agent-seed', 'agent');

  // Genuine runs in working states.
  const pending = await seedProposal(app, config);
  genuine['pending'] = { id: pending.id, correlationId: pending.correlationId };
  const approved = await seedProposal(app, config);
  await decide(app, config, approved, 'approve', ['appr-a']);
  expect(await receiptOf(admin, approved.correlationId)).toBeDefined();
  genuine['approved'] = { id: approved.id, correlationId: approved.correlationId };
  // The login moved this genuine pending run to approved: its row lies, its proposal is genuine.
  const moved = await seedProposal(app, config);
  await app.query(`UPDATE action_runs SET current_state = 'approved', approved_by = 'appr-a' WHERE id = $1`, [moved.id]);
  genuine['moved'] = { id: moved.id, correlationId: moved.correlationId };
  // The owner rewrote this genuine run's correlation_id (only the owner can; the update trigger
  // refuses it otherwise). Its proposal still names the run: it is genuine, reported, kept.
  const renamed = await seedProposal(app, config);
  const newCid = randomUUID();
  await adminSeed(admin, 'UPDATE action_runs SET correlation_id = $2 WHERE id = $1', [renamed.id, newCid]);
  genuine['renamed'] = { id: renamed.id, correlationId: newCid };

  // 500 junk runs across the working states.
  junk = [
    ...await junkRuns(app, 100, { state: 'proposed' }),
    ...await junkRuns(app, 150, { state: 'pending_approval' }),
    ...await junkRuns(app, 100, { state: 'approved' }),
    ...await junkRuns(app, 100, { state: 'executing' }),
    ...await junkRuns(app, 50, { state: 'outcome_unknown' }),
  ];
  // Each: a 'proposed' event under a made-up key id, and a junk decision event...
  await junkEvents(app, junk.map(r => junkProposal(r, { keyId: 'k-made-up' })));
  await junkEvents(app, junk.map(r => ({ runId: r.id, type: 'approved', actor: 'appr-a', metadata: { correlation_id: r.correlationId } })));
  // ...and a junk receipt naming that decision event (the receipt insert check accepts it).
  const { rows: dec } = await admin.query<{ seq_no: string; event_hash: string; correlation_id: string }>(
    `SELECT seq_no, event_hash, metadata->>'correlation_id' AS correlation_id FROM audit_events
      WHERE event_type = 'approved' AND action_run_id = ANY($1::uuid[])`, [junk.map(r => r.id)]);
  await app.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id)
     SELECT d.cid, 'approved',
            jsonb_build_object('v', 1, 'correlation_id', d.cid, 'decision', 'approved', 'approver_id', 'appr-a',
                               'audit_seq_no', d.seq, 'audit_event_hash', d.hash, 'key_id', 'rk-made-up'),
            'junk-signature', 'rk-made-up'
       FROM unnest($1::text[], $2::bigint[], $3::text[]) AS d(cid, seq, hash)`,
    [dec.map(d => d.correlation_id), dec.map(d => Number(d.seq_no)), dec.map(d => d.event_hash)]);
  expect(await junkReceipts()).toBe(500);
});

afterAll(async () => {
  await app?.end().catch(() => undefined);
  await admin?.end();
});

describe('recoverRuns', () => {
  it('dry run (the default) reports the junk and changes nothing', async () => {
    const r = await recoverRuns(admin, config.auditHmacKeys, { apply: false });
    expect(r).toMatchObject({ applied: false, junk: 500, genuine: 4, junkReceipts: 500 });
    expect(r.junkByReason).toEqual({ 'unregistered or unknown key id': 500 });
    expect(r.genuineRowDiffers).toBe(2); // the moved and the renamed run: reported, kept
    expect(await junkLeft()).toBe(500);
    expect(await junkReceipts()).toBe(500);
  });

  it('--apply refuses while an agentgate_app session is connected', async () => {
    await app.query('SELECT 1'); // the pool holds an idle session
    await expect(recoverRuns(admin, config.auditHmacKeys, { apply: true })).rejects.toThrow(RecoverRefused);
    await expect(recoverRuns(admin, config.auditHmacKeys, { apply: true })).rejects.toThrow(/agentgate_app|gateway_role/);
    expect(await junkLeft()).toBe(500);
    await app.end();
  });

  it('refuses to run at all when a registered key id is missing from its ring', async () => {
    await admin.query(`INSERT INTO audit_key_registry (key_id) VALUES ('k-gone')`);
    try {
      await expect(recoverRuns(admin, config.auditHmacKeys, { apply: false })).rejects.toThrow(/k-gone/);
      await expect(recoverRuns(admin, config.auditHmacKeys, { apply: true })).rejects.toThrow(RecoverRefused);
    } finally {
      await admin.query(`DELETE FROM audit_key_registry WHERE key_id = 'k-gone'`);
    }
    expect(await junkLeft()).toBe(500);
  });

  it('rolls back when, after deleting, a genuine run is gone or a delete trigger is still disabled', async () => {
    await expect(recoverRuns(admin, config.auditHmacKeys, { apply: true }, {
      afterDelete: c => c.query('DELETE FROM action_runs WHERE id = $1', [genuine['pending']!.id]).then(() => undefined),
    })).rejects.toThrow(/rolled back/);
    await expect(recoverRuns(admin, config.auditHmacKeys, { apply: true }, {
      afterEnable: c => c.query('ALTER TABLE action_runs DISABLE TRIGGER trig_action_runs_delete').then(() => undefined),
    })).rejects.toThrow(/rolled back/);
    expect(await junkLeft()).toBe(500);
    expect(await genuineLeft()).toBe(4);
    const { rows } = await admin.query<{ tgenabled: string }>(
      `SELECT tgenabled FROM pg_trigger WHERE tgname IN ('trig_action_runs_delete', 'approval_receipts_no_mutate')`);
    expect(rows.map(r => r.tgenabled)).toEqual(['O', 'O']);
  });

  it('--apply removes every junk run and its receipts, and no genuine run', async () => {
    const r = await recoverRuns(admin, config.auditHmacKeys, { apply: true });
    expect(r).toMatchObject({ applied: true, junk: 500, genuine: 4, junkReceipts: 500 });
    expect(await junkLeft()).toBe(0);
    expect(await junkReceipts()).toBe(0);
    expect(await genuineLeft()).toBe(4);
    expect(await receiptOf(admin, genuine['approved']!.correlationId)).toBeDefined();
    // The audit events stay: the chain is append-only, and later genuine events link to them.
    expect(await count('SELECT count(*) AS n FROM audit_events WHERE action_run_id = ANY($1::uuid[])', [junk.map(j => j.id)])).toBe(1000);
    // A run can't be re-created under a removed id (migration 026's insert guard).
    const { rows } = await admin.query<{ tgenabled: string }>(
      `SELECT tgenabled FROM pg_trigger WHERE tgname IN ('trig_action_runs_delete', 'approval_receipts_no_mutate')`);
    expect(rows.map(x => x.tgenabled)).toEqual(['O', 'O']);
  });

  it('a second --apply removes nothing', async () => {
    const r = await recoverRuns(admin, config.auditHmacKeys, { apply: true });
    expect(r).toMatchObject({ applied: true, junk: 0, genuine: 4, junkReceipts: 0 });
    expect(await genuineLeft()).toBe(4);
  });

  it('refuses before migration 029\'s key registry has been filled', async () => {
    await admin.query('DELETE FROM audit_key_registry');
    try {
      await expect(recoverRuns(admin, config.auditHmacKeys, { apply: false })).rejects.toThrow(/register-audit-keys/);
    } finally {
      await admin.query(`INSERT INTO audit_key_registry (key_id) VALUES ('k1')`);
    }
  });
});
