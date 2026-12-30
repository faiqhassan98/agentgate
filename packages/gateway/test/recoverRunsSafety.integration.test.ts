/**
 * recover-runs must not remove a genuine run because the events can't be
 * checked on this machine. Reproduced on 61d93d4: --apply deleted a genuine
 * approved run, with no warning, when
 *   (a) the ring held the right key id with a different value, or
 *   (b) the keys were right but the database's DateStyle was 'German, DMY'
 *       (ALTER DATABASE), so no stored event verified.
 * Three fixes, each tested here:
 *  - safety net, whatever the cause: --apply refuses while a junk candidate's
 *    first proposed event names a ring key id and fails verification, unless
 *    --allow-failed-verification; the dry run says it may be tampering, a wrong
 *    key value or an environment problem;
 *  - (a) the registry's key check value (migration 031): a wrong value is
 *    refused before anything is classified;
 *  - (b) every connection pins DateStyle (src/db/session.ts).
 */
import { createHmac } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { junkRuns } from './helpers/junk';
import { DIST_DIR } from './helpers/gatewayProcess';
import { loadConfig, makeKeyRing, type GatewayConfig } from '../src/config';
import { recoverRuns, RecoverRefused, type RecoverOptions } from '../src/cli/recover-runs';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const DB_NAME = new URL(DB_URL).pathname.slice(1);
const APP_PW = 'safety-app-pw-not-a-secret';
const K1 = 'safety-k1-audit-key-that-is-32-chars';
const K1_WRONG = 'safety-k1-WRONG-value-that-is-32-chars';
const ring = makeKeyRing(K1, 'k1');
/** The check value migration 031 stores: an HMAC of a fixed label and the key id, never the key. */
const checkValue = (key: string, id: string) => createHmac('sha256', key).update(`pactra-audit-key-check-v1\n${id}`).digest('hex');

let admin: Pool;
let app: Pool;
let config: GatewayConfig;

function seedConfig(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'sf-agent', AGENT_TOKEN: 'sf-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'sf-approver', APPROVER_TOKEN: 'sf-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: `k1:${K1}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'7'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: 'sf-redaction-key-that-32-chars!!',
    EXECUTOR_ENABLED: 'false',
  });
  try { return loadConfig(); } finally { process.env = saved; }
}

const exists = async (id: string) => (await admin.query('SELECT 1 FROM action_runs WHERE id = $1', [id])).rowCount === 1;
async function applyOpts(pool: Pool, extra: Partial<RecoverOptions> = {}): Promise<RecoverOptions> {
  return { apply: true, expectJunk: (await recoverRuns(pool, ring, { apply: false })).junkFingerprint, ...extra };
}

/** The built CLI, as an operator runs it (its own connection). Throwaway keys only. */
function cli(args: string[], keys = `k1:${K1}`): { status: number | null; out: Record<string, unknown> } {
  const r = spawnSync(process.execPath, [join(DIST_DIR, 'cli', 'recover-runs.js'), ...args], {
    env: { PATH: process.env['PATH'], DATABASE_ADMIN_URL: DB_URL, AUDIT_HMAC_KEYS: keys, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1' },
    encoding: 'utf8', timeout: 60_000,
  });
  let out: Record<string, unknown> = {};
  try { out = JSON.parse(r.stdout) as Record<string, unknown>; } catch { out = { raw: r.stdout.slice(0, 500), err: r.stderr.slice(0, 500) }; }
  return { status: r.status, out };
}

let genuine: { id: string };

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 2 });
  config = seedConfig();
  genuine = await seedRun(admin, config, {
    state: 'approved', toolName: 'test_write', actionClass: 'write', riskTier: 2, payload: {}, actorId: 'sf-agent', approvedBy: 'sf-approver',
  });
  // As register-audit-keys sets it (the earliest event under k1 verifies with K1).
  await admin.query(`INSERT INTO audit_key_registry (key_id, check_value) VALUES ('k1', $1)`, [checkValue(K1, 'k1')]);
});

afterEach(async () => {
  await admin.query(`ALTER DATABASE "${DB_NAME}" RESET DateStyle`);
});

afterAll(async () => {
  await app?.end().catch(() => undefined);
  await admin?.end();
});

describe('(a) the right key id with a different value', () => {
  it('recover-runs refuses before classifying anything (dry run and --apply), and the genuine run stays', async () => {
    const wrong = makeKeyRing(K1_WRONG, 'k1');
    await expect(recoverRuns(admin, wrong, { apply: false })).rejects.toThrow(/k1.*check value/);
    await expect(recoverRuns(admin, wrong, { apply: true, expectJunk: 'a'.repeat(64), allowFailedVerification: true }))
      .rejects.toThrow(RecoverRefused);
    const r = cli(['--apply', '--expect-junk', 'a'.repeat(64)], `k1:${K1_WRONG}`);
    expect(r.status).toBe(1);
    expect(String(r.out['error'])).toMatch(/k1.*check value/);
    expect(await exists(genuine.id)).toBe(true);
  });
});

describe('(b) the database\'s DateStyle is German, DMY', () => {
  it('the CLI (pinned connection) still finds the run genuine: nothing to remove', async () => {
    await admin.query(`ALTER DATABASE "${DB_NAME}" SET DateStyle = 'German, DMY'`);
    const r = cli([]);
    expect(r.status).toBe(0);
    expect(r.out).toMatchObject({ genuine: 1, junk: 0, junkFailedVerification: 0 });
  });

  it('safety net: on a connection that isn\'t pinned, every event fails; the dry run warns and --apply refuses', async () => {
    await admin.query(`ALTER DATABASE "${DB_NAME}" SET DateStyle = 'German, DMY'`);
    const unpinned = new Pool({ connectionString: DB_URL, max: 1 });
    try {
      const dry = await recoverRuns(unpinned, ring, { apply: false });
      expect(dry).toMatchObject({ genuine: 0, junk: 1, junkFailedVerification: 1 });
      expect(dry.warnings.join('\n')).toMatch(/1 junk run.*ring.*does not verify.*tamper.*wrong key value.*environment.*genuine/s);
      await expect(recoverRuns(unpinned, ring, await applyOpts(unpinned))).rejects.toThrow(/--allow-failed-verification/);
      expect(await exists(genuine.id)).toBe(true); // 61d93d4: deleted, with no warning
    } finally { await unpinned.end(); }
  });
});

describe('a proposed event under a ring key id that fails verification (tampered)', () => {
  let victim: { id: string };

  beforeAll(async () => {
    victim = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_write', payload: { n: 1 }, actorId: 'sf-agent' });
    // The database owner (or anyone past the database's rules) edits the stored event.
    const c = await admin.connect();
    try {
      await c.query('BEGIN');
      await c.query(`SET LOCAL session_replication_role = replica`);
      await c.query(`UPDATE audit_events SET metadata = metadata || '{"edited": true}'::jsonb WHERE action_run_id = $1 AND event_type = 'proposed'`, [victim.id]);
      await c.query('COMMIT');
    } finally { c.release(); }
  });

  it('is counted and warned about; --apply refuses without --allow-failed-verification', async () => {
    const dry = await recoverRuns(admin, ring, { apply: false });
    expect(dry).toMatchObject({ genuine: 1, junk: 1, junkFailedVerification: 1 });
    expect(dry.warnings).toHaveLength(1);
    await expect(recoverRuns(admin, ring, await applyOpts(admin))).rejects.toThrow(/1 run\(s\).*does not verify.*--allow-failed-verification/s);
    expect(await exists(victim.id)).toBe(true);
  });

  it('--allow-failed-verification removes it (the operator\'s explicit decision); the genuine run stays', async () => {
    const r = await recoverRuns(admin, ring, await applyOpts(admin, { allowFailedVerification: true }));
    expect(r).toMatchObject({ applied: true, junk: 1 });
    expect(await exists(victim.id)).toBe(false);
    expect(await exists(genuine.id)).toBe(true);
  });
});

describe('junk with no proposed event', () => {
  it('needs no flag', async () => {
    const junk = await junkRuns(app, 3, { state: 'pending_approval' });
    await app.end();
    const dry = await recoverRuns(admin, ring, { apply: false });
    expect(dry).toMatchObject({ junk: 3, junkFailedVerification: 0, warnings: [] });
    const r = await recoverRuns(admin, ring, await applyOpts(admin));
    expect(r).toMatchObject({ applied: true, junk: 3 });
    for (const j of junk) expect(await exists(j.id)).toBe(false);
    expect(await exists(genuine.id)).toBe(true);
  });
});
