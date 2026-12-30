/**
 * Session defaults on the gateway's own login (ALTER ROLE agentgate_app SET ...).
 *
 * Threat model: the agentgate_app login, no keys. Any role may set its own
 * session defaults, and they outlive a password rotation and the end of every
 * session. Each attack below would stop the gateway for good. At startup the
 * gateway (src/server.ts) runs normaliseRoleSettings on a connection opened
 * with CLEANUP_SESSION_OPTIONS, as the login itself, before its pool opens.
 * The black-box version (the built server, after rotation) is in
 * appRoleAttacks.integration.test.ts.
 */
import { Client, Pool } from 'pg';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { tx } from './helpers/receiptSeed';
import { loadConfig, type GatewayConfig } from '../src/config';
import { batchFlush } from '../src/audit/writer';
import { CLEANUP_SESSION_OPTIONS, normaliseRoleSettings, type RoleSettingsReport } from '../src/db/roleSettings';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
const DB_NAME = new URL(DB_URL).pathname.slice(1);
let admin: Pool;
let config: GatewayConfig;
let appPw = '';

const appUrl = () => {
  const u = new URL(DB_URL);
  return `postgres://agentgate_app:${appPw}@${u.host}${u.pathname}`;
};

async function asApp<T>(fn: (c: Client) => Promise<T>, options?: string): Promise<T> {
  const c = new Client({ connectionString: appUrl(), ...(options ? { options } : {}) });
  c.on('error', () => undefined);
  await c.connect();
  try { return await fn(c); } finally { await c.end().catch(() => undefined); }
}

/** What the gateway does at startup. */
const cleanUp = (): Promise<RoleSettingsReport> => asApp(c => normaliseRoleSettings(c), CLEANUP_SESSION_OPTIONS);

async function storedSettings(): Promise<string[]> {
  const { rows } = await admin.query<{ e: string }>(`
    SELECT (CASE WHEN s.setdatabase = 0 THEN '' ELSE 'db:' END) || unnest(s.setconfig) AS e
      FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole WHERE r.rolname = 'agentgate_app'`);
  return rows.map(r => r.e).sort();
}

/** A fresh session on the login behaves as migration 007 meant: timeouts, writable, public schema. */
async function expectHealthySession(): Promise<void> {
  await asApp(async c => {
    const { rows } = await c.query<{ st: string; lt: string; ro: string; usr: string }>(`
      SELECT current_setting('statement_timeout') AS st, current_setting('lock_timeout') AS lt,
             current_setting('default_transaction_read_only') AS ro, current_user AS usr`);
    expect(rows[0]).toEqual({ st: '5s', lt: '3s', ro: 'off', usr: 'agentgate_app' });
  });
  // and the gateway's writer works on it
  const pool = new Pool({ connectionString: appUrl(), max: 1 });
  try {
    await tx(pool, c => batchFlush(c, [{ actionRunId: null, eventType: 'circuit_tripped', actorId: 'gateway', toolName: 't', payloadHash: '0'.repeat(64), metadata: {} }], config.auditHmacKeys));
  } finally { await pool.end(); }
}

beforeAll(async () => {
  process.env.DATABASE_URL = DB_URL;
  process.env.AGENT_ID = 'rs-agent';
  process.env.AGENT_TOKEN = 'rolesettings-agent-token-32-chars!!';
  process.env.APPROVER_ID = 'rs-approver';
  process.env.APPROVER_TOKEN = 'rolesettings-approver-token-32-char';
  process.env.AUDIT_HMAC_KEYS = 'k1:rolesettings-audit-key-that-32-chars';
  process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
  process.env.PAYLOAD_KEYS = `k1:${'6'.repeat(64)}`;
  process.env.PAYLOAD_ACTIVE_KEY_ID = 'k1';
  process.env.REDACTION_HMAC_KEY = 'rolesettings-redaction-key-32-chars';
  delete process.env.IDENTITY_TABLE_MODE;
  config = loadConfig();
  admin = new Pool({ connectionString: DB_URL, max: 4 });
});

beforeEach(async () => {
  await resetAndMigrate(admin);
  appPw = `rolesettings-pw-${randomUUID()}`;
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${appPw}'`);
});

afterAll(async () => {
  await resetAndMigrate(admin); // leaves the login as migration 007 set it
  await admin.end();
});

describe('the login can store session defaults that would stop the gateway for good', () => {
  const inDb = (s: string) => `ALTER ROLE agentgate_app IN DATABASE "${DB_NAME}" SET ${s}`;
  it.each([
    ['default_transaction_read_only = on', ['ALTER ROLE agentgate_app SET default_transaction_read_only = on'], ['default_transaction_read_only'], []],
    ['search_path = nowhere (this database)', [inDb('search_path = nowhere')], ['search_path@db'], []],
    ['role = gateway_role (no receipt grant)', [`ALTER ROLE agentgate_app SET role = 'gateway_role'`], ['role'], []],
    ['statement_timeout = 0 (the gateway refuses to start)', [`ALTER ROLE agentgate_app SET statement_timeout = 0`], [], ['statement_timeout']],
    ['statement_timeout = 1ms', [`ALTER ROLE agentgate_app SET statement_timeout = '1ms'`], [], ['statement_timeout']],
    ['statement_timeout removed', [`ALTER ROLE agentgate_app RESET statement_timeout`], [], ['statement_timeout']],
    ['lock_timeout = 1ms', [`ALTER ROLE agentgate_app SET lock_timeout = '1ms'`], [], ['lock_timeout']],
    ['statement_timeout = 1ms for this database only', [inDb(`statement_timeout = '1ms'`)], ['statement_timeout@db'], []],
    ['an output format (DateStyle)', [`ALTER ROLE agentgate_app SET DateStyle = 'SQL, DMY'`], ['datestyle'], []],
    ['all of them at once', [
      'ALTER ROLE agentgate_app SET default_transaction_read_only = on', inDb('search_path = nowhere'),
      `ALTER ROLE agentgate_app SET role = 'gateway_role'`, `ALTER ROLE agentgate_app SET statement_timeout = '1ms'`,
      `ALTER ROLE agentgate_app SET lock_timeout = 0`, inDb(`lock_timeout = '1ms'`),
    ], ['default_transaction_read_only', 'lock_timeout@db', 'role', 'search_path@db'], ['lock_timeout', 'statement_timeout']],
  ])('%s: accepted from the login; put right at startup with an alert', async (_n, attack, removed, restored) => {
    await asApp(async c => { for (const sql of attack) await c.query(sql); });
    expect(await storedSettings()).not.toEqual(['lock_timeout=3s', 'statement_timeout=5s']);
    const report = await cleanUp();
    expect(report.removed.sort()).toEqual([...removed].sort());
    expect(report.restored.sort()).toEqual([...restored].sort());
    expect(await storedSettings()).toEqual(['lock_timeout=3s', 'statement_timeout=5s']);
    await expectHealthySession();
  });

  it('nothing stored but migration 007\'s values: nothing changes, nothing reported', async () => {
    expect(await cleanUp()).toEqual({ removed: [], restored: [] });
    expect(await storedSettings()).toEqual(['lock_timeout=3s', 'statement_timeout=5s']);
  });

  it('timeouts an operator tuned within bounds are kept (also when other settings are removed)', async () => {
    await admin.query(`ALTER ROLE agentgate_app SET statement_timeout = '30s'`);
    await admin.query(`ALTER ROLE agentgate_app SET lock_timeout = '2000'`);
    await admin.query(`ALTER ROLE agentgate_app SET default_transaction_read_only = on`);
    expect(await cleanUp()).toEqual({ removed: ['default_transaction_read_only'], restored: [] });
    expect(await storedSettings()).toEqual(['lock_timeout=2000', 'statement_timeout=30s']);
  });

  it('custom (placeholder) settings are refused to the login by PostgreSQL itself', async () => {
    expect(await asApp(c => c.query(`ALTER ROLE agentgate_app SET pactra.junk = 'x'`).then(() => null, (e: Error) => e.message)))
      .toMatch(/permission denied/);
  });

  it('the login can\'t do anything here it couldn\'t already: the clean-up needs no rights but its own', async () => {
    const { rows } = await admin.query<{ createrole: boolean; super: boolean }>(
      `SELECT rolcreaterole AS createrole, rolsuper AS super FROM pg_roles WHERE rolname = 'agentgate_app'`);
    expect(rows[0]).toEqual({ createrole: false, super: false });
    // and other roles' settings are out of its reach
    expect(await asApp(c => c.query(`ALTER ROLE agentgate_verifier SET statement_timeout = '1ms'`).then(() => null, (e: Error) => e.message)))
      .toMatch(/permission denied/);
  });
});

describe('settings that stop a session before the clean-up runs on it (best effort: see docs/operations.md)', () => {
  const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

  it('local_preload_libraries = nope: every plain login fails; the clean-up session overrides it and removes it', async () => {
    await asApp(c => c.query(`ALTER ROLE agentgate_app SET local_preload_libraries = 'nope'`));
    // Without the override the login can't open a session at all.
    await expect(asApp(c => c.query('SELECT 1'))).rejects.toThrow(/nope/);
    const report = await cleanUp();
    expect(report).toEqual({ removed: ['local_preload_libraries'], restored: [] });
    expect(await storedSettings()).toEqual(['lock_timeout=3s', 'statement_timeout=5s']);
    await expectHealthySession();
  });

  it('idle_session_timeout = 1ms: an idle session is ended; the clean-up session overrides it and removes it', async () => {
    await asApp(c => c.query(`ALTER ROLE agentgate_app SET idle_session_timeout = '1ms'`));
    // Without the override the session is ended as soon as it is idle.
    await expect(asApp(async c => { await sleep(200); return c.query('SELECT 1'); })).rejects.toThrow();
    const report = await asApp(async c => { await sleep(200); return normaliseRoleSettings(c); }, CLEANUP_SESSION_OPTIONS);
    expect(report).toEqual({ removed: ['idle_session_timeout'], restored: [] });
    expect(await storedSettings()).toEqual(['lock_timeout=3s', 'statement_timeout=5s']);
    await expectHealthySession();
  });

  it('exit_on_error = on: the clean-up session overrides it and removes it', async () => {
    await asApp(c => c.query(`ALTER ROLE agentgate_app SET exit_on_error = on`));
    const report = await asApp(async c => {
      await c.query('SELECT 1/0').catch(() => undefined); // an error must not end the clean-up session
      return normaliseRoleSettings(c);
    }, CLEANUP_SESSION_OPTIONS);
    expect(report).toEqual({ removed: ['exit_on_error'], restored: [] });
    await expectHealthySession();
  });
});
