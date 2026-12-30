/**
 * The audit key check value (migration 031): for each registered key id, an
 * HMAC of a fixed label and the id under the key (never the key). Only the
 * database owner writes it; the gateway's login and the verifier can read it.
 *
 * register-audit-keys (and migrate, with the ring in its environment) set it
 * only once the earliest event under that id verifies with the ring's value,
 * or the id has no events. The gateway and every CLI that uses the ring refuse
 * a ring whose value for a registered id doesn't match, or a registered id
 * with no check value, and say what to run.
 *
 * Without it (61d93d4), the right key id with a different value made every
 * genuine run under it look like junk (recover-runs --apply deleted them).
 */
import { createHmac } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { restoreLegacy } from './helpers/legacyFixture';
import { DIST_DIR, startGateway } from './helpers/gatewayProcess';
import { LEGACY } from './legacy/legacyKeys';
import { loadConfig, makeKeyRing, type GatewayConfig, type KeyRing } from '../src/config';
import { parseRegisterArgs, registerAuditKeys } from '../src/cli/register-audit-keys';
import { recoverRuns } from '../src/cli/recover-runs';
import { runVerify } from '../src/cli/verify-chain';
import { runExport } from '../src/cli/export-head';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'keycheck-app-pw-not-a-secret';
const K1 = 'keycheck-k1-audit-key-that-is-32-chars';
const K1_WRONG = 'keycheck-k1-WRONG-value-that-is-32-ch';
const K2 = 'keycheck-k2-audit-key-that-is-32-chars';
const PAYLOAD_HEX = 'c'.repeat(64);
const REDACTION = 'keycheck-redaction-key-that-32-chars';
const AGENT_TOKEN = 'keycheck-agent-token-not-secret-32c';
const APPROVER_TOKEN = 'keycheck-approver-token-not-secret-3';
const checkValue = (key: string, id: string) => createHmac('sha256', key).update(`pactra-audit-key-check-v1\n${id}`).digest('hex');
const u = new URL(DB_URL);
const APP_URL = `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`;

let admin: Pool;
let tmp = '';

function ringOf(entries: Record<string, string>, active: string): KeyRing<string> {
  const r = makeKeyRing(entries[active]!, active);
  for (const [id, key] of Object.entries(entries)) r.keys.set(id, key);
  return r;
}
const envKeys = (entries: Record<string, string>) => Object.entries(entries).map(([id, k]) => `${id}:${k}`).join(',');

function seedConfig(entries: Record<string, string>, active: string): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'kc-agent', AGENT_TOKEN, APPROVER_ID: 'kc-approver', APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: envKeys(entries), AUDIT_HMAC_ACTIVE_KEY_ID: active,
    PAYLOAD_KEYS: `k1:${PAYLOAD_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION, EXECUTOR_ENABLED: 'false',
  });
  try { return loadConfig(); } finally { process.env = saved; }
}

const gatewayEnv = (entries: Record<string, string>, active: string): NodeJS.ProcessEnv => ({
  DATABASE_URL: APP_URL, LOG_LEVEL: 'warn', CATALOG_PATH: join(__dirname, 'fixtures', 'tools.json'),
  AGENT_ID: 'kc-agent', AGENT_TOKEN, APPROVER_ID: 'kc-approver', APPROVER_TOKEN,
  AUDIT_HMAC_KEYS: envKeys(entries), AUDIT_HMAC_ACTIVE_KEY_ID: active,
  PAYLOAD_KEYS: `k1:${PAYLOAD_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
  EXECUTOR_ENABLED: 'false', PACTRA_TEST_NO_REGISTER: '1',
});

const registry = async () => (await admin.query<{ key_id: string; check_value: string | null; retired: boolean }>(
  'SELECT key_id, check_value, retired_at IS NOT NULL AS retired FROM audit_key_registry ORDER BY key_id')).rows;

async function fresh(): Promise<void> {
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
}

/** startGateway's error for a gateway that exits during start, or null if it started (and is stopped). */
async function startError(env: NodeJS.ProcessEnv): Promise<string | null> {
  try {
    const gw = await startGateway('keycheck', env);
    await gw.stop();
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  tmp = mkdtempSync(join(tmpdir(), 'pactra-keycheck-'));
});
afterAll(async () => {
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

describe('migration 031', () => {
  beforeAll(fresh);

  it('adds check_value: the owner writes it (format checked), the gateway\'s login only reads it', async () => {
    await admin.query(`INSERT INTO audit_key_registry (key_id) VALUES ('k1')`);
    await expect(admin.query(`UPDATE audit_key_registry SET check_value = 'not-hex' WHERE key_id = 'k1'`)).rejects.toMatchObject({ code: '23514' });
    const app = new Pool({ connectionString: APP_URL, max: 1 });
    try {
      expect((await app.query('SELECT key_id, check_value FROM audit_key_registry')).rows).toEqual([{ key_id: 'k1', check_value: null }]);
      await expect(app.query(`UPDATE audit_key_registry SET check_value = $1`, [checkValue(K1, 'k1')])).rejects.toMatchObject({ code: '42501' });
      await expect(app.query(`INSERT INTO audit_key_registry (key_id, check_value) VALUES ('k9', $1)`, [checkValue(K1, 'k9')])).rejects.toMatchObject({ code: '42501' });
    } finally { await app.end(); }
  });
});

describe('register-audit-keys', () => {
  beforeEach(fresh);

  it('sets the check value once the earliest event under the id verifies; an id with no events gets it at once', async () => {
    await seedRun(admin, seedConfig({ k1: K1 }, 'k1'), { state: 'pending_approval', toolName: 'test_write', payload: {} });
    const r = await registerAuditKeys(admin, ringOf({ k1: K1, k2: K2 }, 'k1'));
    expect(r.checkValuesSet).toEqual(['k1', 'k2']);
    expect(await registry()).toEqual([
      { key_id: 'k1', check_value: checkValue(K1, 'k1'), retired: false },
      { key_id: 'k2', check_value: checkValue(K2, 'k2'), retired: false },
    ]);
    expect((await registerAuditKeys(admin, ringOf({ k1: K1, k2: K2 }, 'k1'))).checkValuesSet).toEqual([]); // again: nothing to do
  });

  it('refuses a wrong value for an id with events (its earliest event doesn\'t verify); nothing is changed', async () => {
    await seedRun(admin, seedConfig({ k1: K1 }, 'k1'), { state: 'pending_approval', toolName: 'test_write', payload: {} });
    await expect(registerAuditKeys(admin, ringOf({ k1: K1_WRONG }, 'k1'))).rejects.toThrow(/earliest event under k1.*does not verify/);
    expect(await registry()).toEqual([]);
  });

  it('refuses a value that differs from the registered check value (never overwritten)', async () => {
    await registerAuditKeys(admin, ringOf({ k1: K1 }, 'k1'));
    await expect(registerAuditKeys(admin, ringOf({ k1: K1_WRONG }, 'k1'))).rejects.toThrow(/k1.*check value/);
    expect((await registry())[0]!.check_value).toBe(checkValue(K1, 'k1'));
  });

  it('junk under an id with no genuine events: refused, then the owner override (not for the active id)', async () => {
    await registerAuditKeys(admin, ringOf({ k1: K1 }, 'k1'));
    // The login appends junk under k2 before the owner registers it (rotation step 1 to 2).
    const app = new Pool({ connectionString: APP_URL, max: 1 });
    try {
      const [run] = await junkRuns(app, 1, { state: 'pending_approval' });
      await junkEvents(app, [junkProposal(run!, { keyId: 'k2' })]);
    } finally { await app.end(); }
    const both = ringOf({ k1: K1, k2: K2 }, 'k1');
    await expect(registerAuditKeys(admin, both)).rejects.toThrow(/earliest event under k2.*does not verify.*--override-unverified k2/s);
    expect((await registry()).map(r => r.key_id)).toEqual(['k1']);
    await expect(registerAuditKeys(admin, ringOf({ k1: K1, k2: K2 }, 'k2'), { overrideUnverified: ['k2'] })).rejects.toThrow(/active/);
    const r = await registerAuditKeys(admin, both, { overrideUnverified: ['k2'] });
    expect(r).toMatchObject({ checkValuesSet: ['k2'], overridden: ['k2'] });
    expect((await registry())[1]).toEqual({ key_id: 'k2', check_value: checkValue(K2, 'k2'), retired: false });
  });

  it('arguments', () => {
    expect(parseRegisterArgs([])).toEqual({ retire: null, overrideUnverified: [] });
    expect(parseRegisterArgs(['--override-unverified', 'k2', '--override-unverified', 'k3'])).toEqual({ retire: null, overrideUnverified: ['k2', 'k3'] });
    expect(parseRegisterArgs(['--override-unverified'])).toHaveProperty('error');
    expect(parseRegisterArgs(['--override-unverified', 'bad id!'])).toHaveProperty('error');
  });
});

describe('the gateway and the CLIs refuse a wrong or missing value', () => {
  beforeAll(async () => {
    await fresh();
    await registerAuditKeys(admin, ringOf({ k1: K1 }, 'k1'));
    await seedRun(admin, seedConfig({ k1: K1 }, 'k1'), { state: 'pending_approval', toolName: 'test_write', payload: {} });
  });

  it('the gateway refuses to start with a wrong value, and says so', async () => {
    const err = await startError(gatewayEnv({ k1: K1_WRONG }, 'k1'));
    expect(err).toMatch(/exited during start/);
    expect(err).toMatch(/k1.*check value/);
    expect(await startError(gatewayEnv({ k1: K1 }, 'k1'))).toBeNull();
  });

  it('the gateway refuses to start while a registered id in its ring has no check value, and says what to run', async () => {
    await admin.query(`UPDATE audit_key_registry SET check_value = NULL WHERE key_id = 'k1'`);
    try {
      const err = await startError(gatewayEnv({ k1: K1 }, 'k1'));
      expect(err).toMatch(/k1.*no check value.*register-audit-keys/);
      await expect(recoverRuns(admin, ringOf({ k1: K1 }, 'k1'), { apply: false })).rejects.toThrow(/no check value.*register-audit-keys/);
    } finally {
      await admin.query(`UPDATE audit_key_registry SET check_value = $1 WHERE key_id = 'k1'`, [checkValue(K1, 'k1')]);
    }
  });

  it('verify-chain, export-head and manage-identity refuse a wrong value', async () => {
    const wrong = ringOf({ k1: K1_WRONG }, 'k1');
    const v = await runVerify({ databaseUrl: DB_URL, keyRing: wrong, batch: 500, headFile: null });
    expect(v).toMatchObject({ exitCode: 2 });
    expect(v.output).toMatch(/k1.*check value/);
    expect(await runVerify({ databaseUrl: DB_URL, keyRing: ringOf({ k1: K1 }, 'k1'), batch: 500, headFile: null })).toMatchObject({ exitCode: 0 });

    const e = await runExport({ databaseUrl: DB_URL, auditHmacKeys: wrong, outPath: join(tmp, 'head.json') });
    expect(e).toMatchObject({ exitCode: 2 });
    expect(e.output).toMatch(/k1.*check value/);
    expect(readdirSync(tmp)).not.toContain('head.json');

    const m = spawnSync(process.execPath, [join(DIST_DIR, 'cli', 'manage-identity.js'), 'disable', 'nobody'], {
      env: { PATH: process.env['PATH'], DATABASE_ADMIN_URL: DB_URL, AUDIT_HMAC_KEYS: `k1:${K1_WRONG}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1' },
      encoding: 'utf8', timeout: 60_000,
    });
    expect(m.status).toBe(2);
    expect(m.stderr).toMatch(/k1.*check value/);
  });
});

describe('rotation k1 to k2', () => {
  beforeAll(fresh);

  it('works: add k2, register it, make it active; runs under both keys stay genuine', async () => {
    await registerAuditKeys(admin, ringOf({ k1: K1 }, 'k1'));
    expect(await startError(gatewayEnv({ k1: K1 }, 'k1'))).toBeNull();
    await seedRun(admin, seedConfig({ k1: K1 }, 'k1'), { state: 'pending_approval', toolName: 'test_write', payload: {} });

    // 1. add k2 to the ring (k1 still active); 2. register; 3. make k2 active.
    expect(await startError(gatewayEnv({ k1: K1, k2: K2 }, 'k1'))).toBeNull();
    expect((await registerAuditKeys(admin, ringOf({ k1: K1, k2: K2 }, 'k1'))).checkValuesSet).toEqual(['k2']);
    expect(await startError(gatewayEnv({ k1: K1, k2: K2 }, 'k2'))).toBeNull();
    await seedRun(admin, seedConfig({ k1: K1, k2: K2 }, 'k2'), { state: 'pending_approval', toolName: 'test_write', payload: {} });

    const keys = ringOf({ k1: K1, k2: K2 }, 'k2');
    expect(await recoverRuns(admin, keys, { apply: false })).toMatchObject({ genuine: 2, junk: 0 });
    expect((await registry()).map(r => [r.key_id, r.check_value])).toEqual([['k1', checkValue(K1, 'k1')], ['k2', checkValue(K2, 'k2')]]);
  });
});

describe('an existing database upgrades cleanly with npm run migrate', () => {
  it('migrate.js, with the ring in its environment, applies 028 to 031 and sets the check value; the gateway starts and lists the runs verified', async () => {
    await restoreLegacy(admin, 'pre028');
    // A real install records its applied migrations (the fixture was built without migrate.js).
    const dir = join(__dirname, '../../../migrations');
    await admin.query(`CREATE TABLE schema_migrations (filename TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), checksum TEXT)`);
    for (const f of readdirSync(dir).filter(f => f.endsWith('.sql') && Number(f.slice(0, 3)) <= 27)) {
      await admin.query('INSERT INTO schema_migrations (filename) VALUES ($1)', [f]);
    }
    const m = spawnSync(process.execPath, [join(__dirname, '..', 'scripts', 'migrate.js')], {
      env: {
        PATH: process.env['PATH'], DATABASE_ADMIN_URL: DB_URL, NODE_ENV: 'production',
        AUDIT_HMAC_KEYS: `${LEGACY.auditKeyId}:${LEGACY.auditKey}`, AUDIT_HMAC_ACTIVE_KEY_ID: LEGACY.auditKeyId,
      },
      encoding: 'utf8', timeout: 120_000,
    });
    expect({ status: m.status, err: m.stderr.slice(0, 500) }).toEqual({ status: 0, err: expect.any(String) });
    expect(m.stdout).toMatch(/apply 031_/);
    expect(m.stdout).toMatch(new RegExp(`check value set: ${LEGACY.auditKeyId}`));
    expect(await registry()).toEqual([{ key_id: LEGACY.auditKeyId, check_value: checkValue(LEGACY.auditKey, LEGACY.auditKeyId), retired: false }]);

    await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${LEGACY.appPassword}'`);
    const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as unknown;
    const catalogPath = join(tmp, 'legacy-tools.json');
    writeFileSync(catalogPath, JSON.stringify(catalog));
    const gw = await startGateway('keycheck-legacy', {
      DATABASE_URL: `postgres://agentgate_app:${LEGACY.appPassword}@${u.host}${u.pathname}`,
      LOG_LEVEL: 'warn', CATALOG_PATH: catalogPath,
      AGENT_ID: LEGACY.agentId, AGENT_TOKEN: LEGACY.agentToken, APPROVER_ID: LEGACY.approverId, APPROVER_TOKEN: LEGACY.approverToken,
      AUDIT_HMAC_KEYS: `${LEGACY.auditKeyId}:${LEGACY.auditKey}`, AUDIT_HMAC_ACTIVE_KEY_ID: LEGACY.auditKeyId,
      PAYLOAD_KEYS: `k1:${LEGACY.payloadKeyHex}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: LEGACY.redactionKey,
      EXECUTOR_ENABLED: 'false', PACTRA_TEST_NO_REGISTER: '1',
    });
    try {
      const res = await fetch(`${gw.base}/runs?state=executed,failed,rejected,expired,blocked&limit=50`, {
        headers: { Authorization: `Bearer ${LEGACY.approverToken}` },
      });
      const body = await res.json() as { runs: Array<{ verified: boolean }>; unverified_hidden: number };
      expect(body.runs).toHaveLength(14);
      expect(body.runs.every(r => r.verified)).toBe(true);
      expect(body.unverified_hidden).toBe(0);
    } finally {
      await gw.stop();
    }
  });
});
