/**
 * recover-runs safeguards against removing genuine runs, and against applying
 * a different set of junk than the dry run showed:
 *  - a genuine run signed with a key that is in neither the ring nor the
 *    registry (a database upgraded with only a newer key registered) looks
 *    like junk. Reproduced on b64684d: reported as junk and deleted by
 *    --apply. Now --apply refuses while any candidate's first proposed event
 *    names a key id that is neither in the ring nor retired, unless
 *    --allow-unknown-keys, and the dry run says so plainly.
 *  - --expect-junk takes the dry run's fingerprint (sorted junk run ids with
 *    their states, and the junk receipt ids): the same count with a different
 *    set, or a run moved to another state, is refused.
 */
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { adminSeed } from './helpers/adminSeed';
import { seedRun } from './helpers/seedRuns';
import { junkRuns } from './helpers/junk';
import { loadConfig, makeKeyRing, type GatewayConfig } from '../src/config';
import { recoverRuns, RecoverRefused, type RecoverOptions } from '../src/cli/recover-runs';
import { keyCheckValue } from '../src/audit/keyRegistry';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'recover-keys-app-pw-not-a-secret';
const K1 = 'rk-k1-audit-key-that-is-32-chars!!';
const K2 = 'rk-k2-audit-key-that-is-32-chars!!';
const ring2 = makeKeyRing(K2, 'k2');

let admin: Pool;
let app: Pool;

function configWith(keys: string, active: string): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'rk-agent', AGENT_TOKEN: 'rk-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'rk-approver', APPROVER_TOKEN: 'rk-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: keys, AUDIT_HMAC_ACTIVE_KEY_ID: active,
    PAYLOAD_KEYS: `k1:${'9'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: 'rk-redaction-key-that-32-chars!!',
    EXECUTOR_ENABLED: 'false',
  });
  try { return loadConfig(); } finally { process.env = saved; }
}

const exists = async (id: string) => (await admin.query('SELECT 1 FROM action_runs WHERE id = $1', [id])).rowCount === 1;
const dry = () => recoverRuns(admin, ring2, { apply: false });
async function applyWith(extra: Partial<RecoverOptions> = {}) {
  return recoverRuns(admin, ring2, { apply: true, expectJunk: (await dry()).junkFingerprint, ...extra });
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 2 });
});
afterAll(async () => { await app?.end().catch(() => undefined); await admin.end(); });

describe('a genuine run under a key missing from the ring and the registry', () => {
  let oldRun: { id: string };
  let newRun: { id: string };

  beforeAll(async () => {
    // Signed with k1, before the upgrade; the database is then upgraded with only k2 in the ring and the registry.
    oldRun = await seedRun(admin, configWith(`k1:${K1}`, 'k1'), {
      state: 'approved', toolName: 'test_read', actionClass: 'read', riskTier: 1, payload: {}, actorId: 'rk-agent', approvedBy: 'rk-approver',
    });
    newRun = await seedRun(admin, configWith(`k2:${K2}`, 'k2'), {
      state: 'pending_approval', toolName: 'test_write', actionClass: 'write', riskTier: 2, payload: {}, actorId: 'rk-agent',
    });
    await admin.query(`INSERT INTO audit_key_registry (key_id, check_value) VALUES ('k2', $1)`, [keyCheckValue(K2, 'k2')]);
  });

  it('the dry run counts it as junk, and says plainly it may be a genuine run whose key is missing', async () => {
    const r = await dry();
    expect(r).toMatchObject({ genuine: 1, junk: 1, junkByKeyId: { k1: 1 }, junkUnderUnknownKey: 1 });
    expect(r.warnings.join('\n')).toMatch(/k1.*may be genuine.*missing/s);
  });

  it('--apply refuses (b64684d: deleted it), and nothing is removed', async () => {
    const err = await applyWith().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RecoverRefused);
    expect(String((err as Error).message)).toMatch(/neither in the ring nor retired.*--allow-unknown-keys/s);
    expect(await exists(oldRun.id)).toBe(true);
    expect(await exists(newRun.id)).toBe(true);
  });

  it('once the key is back in the ring (and registered), the run is genuine and nothing is junk', async () => {
    await admin.query(`INSERT INTO audit_key_registry (key_id, check_value) VALUES ('k1', $1)`, [keyCheckValue(K1, 'k1')]);
    try {
      const both = makeKeyRing(K2, 'k2');
      both.keys.set('k1', K1);
      const r = await recoverRuns(admin, both, { apply: false });
      expect(r).toMatchObject({ genuine: 2, junk: 0, junkUnderUnknownKey: 0, warnings: [] });
    } finally {
      await admin.query(`DELETE FROM audit_key_registry WHERE key_id = 'k1'`);
    }
  });

  it('--allow-unknown-keys removes it: the operator\'s explicit decision', async () => {
    const r = await applyWith({ allowUnknownKeys: true });
    expect(r).toMatchObject({ applied: true, junk: 1 });
    expect(await exists(oldRun.id)).toBe(false);
    expect(await exists(newRun.id)).toBe(true);
  });
});

describe('--expect-junk is the dry run\'s fingerprint', () => {
  it('the same count with a different set is refused; a run moved to another state too', async () => {
    const junk = await junkRuns(app, 3, { state: 'pending_approval' });
    const before = await dry();
    expect(before.junk).toBe(3);
    expect(before.junkFingerprint).toMatch(/^[0-9a-f]{64}$/);

    // Swap one junk run for another: still 3.
    await adminSeed(admin, 'DELETE FROM action_runs WHERE id = $1', [junk[0]!.id]);
    const [added] = await junkRuns(app, 1, { state: 'pending_approval' });
    const after = await dry();
    expect(after.junk).toBe(3);
    expect(after.junkFingerprint).not.toBe(before.junkFingerprint);

    // The login moves one to another state: the fingerprint changes too.
    await app.query(`UPDATE action_runs SET current_state = 'rejected' WHERE id = $1`, [added!.id]);
    const moved = await dry();
    expect(moved.junk).toBe(3);
    expect(moved.junkFingerprint).not.toBe(after.junkFingerprint);
    await app.end(); // --apply refuses while the login is connected

    for (const stale of [before.junkFingerprint, after.junkFingerprint]) {
      await expect(recoverRuns(admin, ring2, { apply: true, expectJunk: stale })).rejects.toThrow(/fingerprint/);
    }
    expect(await exists(added!.id)).toBe(true);
    expect((await dry()).junk).toBe(3);

    const r = await recoverRuns(admin, ring2, { apply: true, expectJunk: moved.junkFingerprint });
    expect(r).toMatchObject({ applied: true, junk: 3 });
    expect((await dry()).junk).toBe(0);
  });
});
