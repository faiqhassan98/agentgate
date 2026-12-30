/**
 * recover-runs (src/cli/recover-runs.ts) against a real database: the owner-run
 * recovery that removes junk runs the gateway's database login left, in every
 * state, with their junk receipts, and empties circuit_breaker and rate_cap.
 *
 * Threat model: the attacker had the agentgate_app login and no key. Each junk
 * working-state run here also has a 'proposed' event under a made-up key id, a
 * junk decision event and a junk receipt for that decision, so nothing the
 * login can add makes a junk run look protected. Junk finished runs carry no
 * retention date, or one in the year 9999 (retention never removes them).
 * Genuine runs (including one whose row the login moved to a state its audit
 * events don't reach, and a finished one) must all survive. Real runs written
 * by older gateways are in legacyUpgrade.integration.test.ts.
 */
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';
import { loadConfig, type GatewayConfig } from '../src/config';
import { CATALOG_VERSION, createIdentity, decide, receiptOf, seedProposal } from './helpers/receiptSeed';
import { junkEvents, junkProposal, junkRuns, type JunkRun } from './helpers/junk';
import { keyCheckValue } from '../src/audit/keyRegistry';
import { junkFingerprint, parseRecoverArgs, recoverRuns, RecoverRefused, type RecoverOptions } from '../src/cli/recover-runs';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'recover-app-pw-not-a-secret';

let admin: Pool;
let app: Pool;
let config: GatewayConfig;
const genuine: Record<string, { id: string; correlationId: string }> = {};
let junk: JunkRun[] = [];
let retiredJunk: JunkRun[] = [];
const JUNK = 500 + 250 + 1;
const { privateKey } = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'der' } });
const K1 = 'recover-audit-key-that-is-32-chars!';
const RECEIPT_KEY = Buffer.from(privateKey as unknown as ArrayBuffer).toString('base64url');

function configFor(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: 'recover-token-pepper-32-chars-min!!',
    AUDIT_HMAC_KEYS: `k1:${K1}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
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
const junkLeft = () => count('SELECT count(*) AS n FROM action_runs WHERE id = ANY($1::uuid[])', [[...junk, ...retiredJunk].map(r => r.id)]);
const junkReceipts = () => count('SELECT count(*) AS n FROM approval_receipts WHERE correlation_id = ANY($1::text[])', [junk.map(r => r.correlationId)]);
const genuineLeft = () => count('SELECT count(*) AS n FROM action_runs WHERE id = ANY($1::uuid[])', [Object.values(genuine).map(r => r.id)]);

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  // As register-audit-keys sets it (migration 031: the check value of the ring's k1).
  await admin.query(`INSERT INTO audit_key_registry (key_id, check_value) VALUES ('k1', $1)`, [keyCheckValue(K1, 'k1')]);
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
  // A genuine finished run.
  const rejected = await seedProposal(app, config);
  await decide(app, config, rejected, 'reject', ['appr-a']);
  genuine['rejected'] = { id: rejected.id, correlationId: rejected.correlationId };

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

  // 250 junk finished runs that retention would never remove: no retention date, or the year 9999.
  // Each with a 'proposed' event under the registered key id k1 that doesn't verify (no key).
  const finished = [
    ...await junkRuns(app, 100, { state: 'rejected', retention: 'none' }),
    ...await junkRuns(app, 100, { state: 'executed', retention: 'year9999' }),
    ...await junkRuns(app, 50, { state: 'blocked', retention: 'none' }),
  ];
  await junkEvents(app, finished.map(r => junkProposal(r, { keyId: 'k1' })));
  junk.push(...finished);

  // One junk pending run whose proposed event names a retired key id (k-old: registered, then retired).
  await admin.query(`INSERT INTO audit_key_registry (key_id, retired_at) VALUES ('k-old', clock_timestamp())`);
  retiredJunk = await junkRuns(app, 1, { state: 'pending_approval' });
  await junkEvents(app, retiredJunk.map(r => junkProposal(r, { keyId: 'k-old' })));

  // Breaker and rate rows the gateway never wrote (within migration 030's bounds).
  await app.query(`INSERT INTO circuit_breaker (tool_name, error_count, tripped, tripped_at, reset_at)
                   VALUES ('create_pull_request', 1000, true, clock_timestamp(), clock_timestamp() + interval '23 hours')`);
  await app.query(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
                   VALUES ('agent-seed', 'get_issue', date_trunc('minute', clock_timestamp()), 1000000)`);
});

afterAll(async () => {
  await app?.end().catch(() => undefined);
  await admin?.end();
});

/**
 * --apply with the current dry run's fingerprint (the 500 'k-made-up' runs need --allow-unknown-keys, the
 * 250 under k1 that don't verify --allow-failed-verification).
 */
const apply = async (extra: Partial<RecoverOptions> = {}): Promise<RecoverOptions> => ({
  apply: true, expectJunk: (await recoverRuns(admin, config.auditHmacKeys, { apply: false })).junkFingerprint,
  allowRetiredKeys: true, allowUnknownKeys: true, allowFailedVerification: true, ...extra,
});
const FP_A = 'a'.repeat(64);

describe('recoverRuns', () => {
  it('dry run (the default) reports the junk by state, reason and key id, and changes nothing', async () => {
    const r = await recoverRuns(admin, config.auditHmacKeys, { apply: false });
    expect(r).toMatchObject({
      applied: false, junk: JUNK, genuine: 5, junkReceipts: 500, junkUnderRetiredKey: 1, junkUnderUnknownKey: 500, unknownKeyIds: ['k-made-up'],
      junkFailedVerification: 250,
    });
    expect(r.junkByReason).toEqual({
      'key id neither in the ring nor retired (may be genuine)': 500, 'proposed event does not verify': 250,
      'retired key id (can\'t be checked)': 1,
    });
    expect(r.warnings).toHaveLength(3);
    expect(r.warnings[0]).toMatch(/500 junk run.*k-made-up.*may be genuine runs whose key is missing/);
    expect(r.warnings[1]).toMatch(/250 junk run.*does not verify.*tampering, OR a wrong key value or an environment problem/);
    expect(r.warnings[2]).toMatch(/1 junk run.*retired/);
    expect(r.junkFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(r.junkByKeyId).toEqual({ 'k-made-up': 500, k1: 250, 'k-old': 1 });
    expect(r.byState).toEqual({
      proposed: { genuine: 0, junk: 100 }, pending_approval: { genuine: 2, junk: 151 },
      approved: { genuine: 2, junk: 100 }, executing: { genuine: 0, junk: 100 }, outcome_unknown: { genuine: 0, junk: 50 },
      rejected: { genuine: 1, junk: 100 }, executed: { genuine: 0, junk: 100 }, blocked: { genuine: 0, junk: 50 },
    });
    expect(r.genuineRowDiffers).toBe(2); // the moved and the renamed run: reported, kept
    expect(r).toMatchObject({ breakerRows: 1, breakerTripped: 1, breakerToolsSample: ['create_pull_request'], rateCapRows: 1 });
    expect(await junkLeft()).toBe(JUNK);
    expect(await junkReceipts()).toBe(500);
  });

  it('arguments: --apply needs --expect-junk', () => {
    expect(parseRecoverArgs([])).toEqual({
      apply: false, expectJunk: undefined, allowRetiredKeys: false, allowUnknownKeys: false, allowFailedVerification: false,
    });
    expect(parseRecoverArgs(['--allow-failed-verification'])).toHaveProperty('error');
    expect(parseRecoverArgs(['--apply', '--expect-junk', FP_A, '--allow-failed-verification']))
      .toMatchObject({ apply: true, expectJunk: FP_A, allowFailedVerification: true });
    expect(parseRecoverArgs(['--apply'])).toHaveProperty('error');
    expect(parseRecoverArgs(['--apply', '--expect-junk', 'x'])).toHaveProperty('error');
    expect(parseRecoverArgs(['--apply', '--expect-junk', '3'])).toHaveProperty('error'); // a count is no longer accepted
    expect(parseRecoverArgs(['--apply', '--expect-junk', 'A'.repeat(64)])).toHaveProperty('error');
    expect(parseRecoverArgs(['--expect-junk', FP_A])).toHaveProperty('error');
    expect(parseRecoverArgs(['--allow-unknown-keys'])).toHaveProperty('error');
    expect(parseRecoverArgs(['--apply', '--expect-junk', FP_A, '--allow-retired-keys', '--allow-unknown-keys']))
      .toEqual({ apply: true, expectJunk: FP_A, allowRetiredKeys: true, allowUnknownKeys: true, allowFailedVerification: false });
  });

  it('--apply refuses while an agentgate_app session is connected', async () => {
    await app.query('SELECT 1'); // the pool holds an idle session
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply())).rejects.toThrow(RecoverRefused);
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply())).rejects.toThrow(/agentgate_app|gateway_role/);
    expect(await junkLeft()).toBe(JUNK);
    await app.end();
  });

  it('--apply refuses when the junk set\'s fingerprint differs from --expect-junk', async () => {
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply({ expectJunk: FP_A }))).rejects.toThrow(/fingerprint/);
    expect(await junkLeft()).toBe(JUNK);
  });

  it('--apply refuses while a run\'s proposed event names a retired key id, unless --allow-retired-keys', async () => {
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply({ allowRetiredKeys: false }))).rejects.toThrow(/retired audit key id/);
    expect(await junkLeft()).toBe(JUNK);
  });

  it('--apply refuses while a run\'s proposed event names a ring key id and fails verification, unless --allow-failed-verification', async () => {
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply({ allowFailedVerification: false })))
      .rejects.toThrow(/250 run\(s\).*does not verify.*--allow-failed-verification/s);
    expect(await junkLeft()).toBe(JUNK);
  });

  it('--apply refuses while a run\'s proposed event names a key id neither in the ring nor retired, unless --allow-unknown-keys', async () => {
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply({ allowUnknownKeys: false })))
      .rejects.toThrow(/500 run\(s\).*k-made-up.*neither in the ring nor retired.*--allow-unknown-keys/);
    expect(await junkLeft()).toBe(JUNK);
  });

  it('refuses to run at all when a registered key id is missing from its ring', async () => {
    const opts = await apply();
    await admin.query(`INSERT INTO audit_key_registry (key_id) VALUES ('k-gone')`);
    try {
      await expect(recoverRuns(admin, config.auditHmacKeys, { apply: false })).rejects.toThrow(/k-gone/);
      await expect(recoverRuns(admin, config.auditHmacKeys, opts)).rejects.toThrow(/k-gone/);
    } finally {
      await admin.query(`DELETE FROM audit_key_registry WHERE key_id = 'k-gone'`);
    }
    expect(await junkLeft()).toBe(JUNK);
  });

  it('rolls back when, after deleting, a genuine run is gone or a delete trigger is still disabled', async () => {
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply(), {
      afterDelete: c => c.query('DELETE FROM action_runs WHERE id = $1', [genuine['pending']!.id]).then(() => undefined),
    })).rejects.toThrow(/rolled back/);
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply(), {
      afterDelete: c => c.query('DELETE FROM action_runs WHERE id = $1', [genuine['rejected']!.id]).then(() => undefined),
    })).rejects.toThrow(/rolled back/);
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply(), {
      afterEnable: c => c.query('ALTER TABLE action_runs DISABLE TRIGGER trig_action_runs_delete').then(() => undefined),
    })).rejects.toThrow(/rolled back/);
    await expect(recoverRuns(admin, config.auditHmacKeys, await apply(), {
      afterDelete: c => c.query(`INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
                                 VALUES ('x', 'y', date_trunc('minute', clock_timestamp()), 1)`).then(() => undefined),
    })).rejects.toThrow(/rolled back/);
    expect(await junkLeft()).toBe(JUNK);
    expect(await genuineLeft()).toBe(5);
    expect(await count('SELECT count(*) AS n FROM circuit_breaker')).toBe(1);
    const { rows } = await admin.query<{ tgenabled: string }>(
      `SELECT tgenabled FROM pg_trigger WHERE tgname IN ('trig_action_runs_delete', 'approval_receipts_no_mutate')`);
    expect(rows.map(r => r.tgenabled)).toEqual(['O', 'O']);
  });

  it('--apply removes every junk run (every state) and its receipts, empties the breaker and rate tables, and keeps every genuine run', async () => {
    const r = await recoverRuns(admin, config.auditHmacKeys, await apply());
    expect(r).toMatchObject({ applied: true, junk: JUNK, genuine: 5, junkReceipts: 500 });
    expect(await junkLeft()).toBe(0); // fad9bdf: the 250 finished junk runs stayed
    expect(await junkReceipts()).toBe(0);
    expect(await genuineLeft()).toBe(5);
    expect(await count('SELECT count(*) AS n FROM circuit_breaker')).toBe(0);
    expect(await count('SELECT count(*) AS n FROM rate_cap')).toBe(0);
    expect(await receiptOf(admin, genuine['approved']!.correlationId)).toBeDefined();
    // The audit events stay: the chain is append-only, and later genuine events link to them.
    expect(await count('SELECT count(*) AS n FROM audit_events WHERE action_run_id = ANY($1::uuid[])', [junk.map(j => j.id)])).toBe(1250);
    const { rows } = await admin.query<{ tgenabled: string }>(
      `SELECT tgenabled FROM pg_trigger WHERE tgname IN ('trig_action_runs_delete', 'approval_receipts_no_mutate')`);
    expect(rows.map(x => x.tgenabled)).toEqual(['O', 'O']);
  });

  it('a second --apply removes nothing', async () => {
    const r = await recoverRuns(admin, config.auditHmacKeys, { apply: true, expectJunk: junkFingerprint([], []) });
    expect(r).toMatchObject({ applied: true, junk: 0, genuine: 5, junkReceipts: 0 });
    expect(await genuineLeft()).toBe(5);
  });

  it('refuses before migration 029\'s key registry has been filled', async () => {
    await admin.query('DELETE FROM audit_key_registry');
    try {
      await expect(recoverRuns(admin, config.auditHmacKeys, { apply: false })).rejects.toThrow(/register-audit-keys/);
    } finally {
      await admin.query(`INSERT INTO audit_key_registry (key_id, check_value) VALUES ('k1', $1)`, [keyCheckValue(K1, 'k1')]);
    }
  });
});
