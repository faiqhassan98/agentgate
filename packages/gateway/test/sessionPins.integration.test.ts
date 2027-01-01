/**
 * Session settings that change how a stored event is read are pinned by a
 * startup option on every connection (src/db/session.ts), which outranks role
 * and database settings.
 *
 * Reproduced on 61d93d4: with the database's DateStyle set to 'German, DMY'
 * (ALTER DATABASE), no stored event verified, so every genuine run looked like
 * junk (the gateway hid them; recover-runs --apply deleted them). The
 * gateway's own login can set the same for itself (ALTER ROLE agentgate_app
 * SET ...) while the gateway runs: every connection the pool opens after that
 * read (and wrote) events wrongly until a restart.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { startGateway } from './helpers/gatewayProcess';
import { PgProxy } from './helpers/pgProxy';
import { loadConfig, makeKeyRing, type GatewayConfig } from '../src/config';
import { pinnedConnection, PINNED_SETTINGS } from '../src/db/session';
import { recoverRuns } from '../src/cli/recover-runs';
import { registerAuditKeys } from '../src/cli/register-audit-keys';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'pins-app-pw-not-a-secret';
const AUDIT_KEY = 'pins-audit-key-that-is-32-chars!!';
const PAYLOAD_HEX = 'b'.repeat(64);
const REDACTION = 'pins-redaction-key-that-32-chars!';
const AGENT_TOKEN = 'pins-agent-token-not-a-secret-32c';
const APPROVER_TOKEN = 'pins-approver-token-not-secret-32';
const ring = makeKeyRing(AUDIT_KEY, 'k1');
const u = new URL(DB_URL);
const DB_NAME = u.pathname.slice(1);
const APP_URL = `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`;

/** Values unlike the pinned ones, for every pinned setting (database level and role level). */
const HOSTILE_DB: Record<string, string> = {
  DateStyle: 'German, DMY', IntervalStyle: 'sql_standard', TimeZone: 'America/St_Johns', client_encoding: 'LATIN1',
  extra_float_digits: '-15', bytea_output: 'escape', standard_conforming_strings: 'off',
};
const HOSTILE_ROLE: Record<string, string> = { ...HOSTILE_DB, DateStyle: 'SQL, DMY', TimeZone: 'Asia/Kathmandu', IntervalStyle: 'iso_8601' };

let admin: Pool;
let tmp = '';
let catalogPath = '';
let config: GatewayConfig;

function seedConfig(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'pins-agent', AGENT_TOKEN, APPROVER_ID: 'pins-approver', APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${PAYLOAD_HEX}`,
    PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION, EXECUTOR_ENABLED: 'false',
  });
  try { return loadConfig(); } finally { process.env = saved; }
}

const gatewayEnv = (): NodeJS.ProcessEnv => ({
  DATABASE_URL: APP_URL, LOG_LEVEL: 'warn', CATALOG_PATH: catalogPath,
  AGENT_ID: 'pins-agent', AGENT_TOKEN, APPROVER_ID: 'pins-approver', APPROVER_TOKEN,
  AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
  PAYLOAD_KEYS: `k1:${PAYLOAD_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION,
  EXECUTOR_ENABLED: 'false', PACTRA_TEST_NO_REGISTER: '1',
});

async function setDatabase(values: Record<string, string> | null): Promise<void> {
  for (const name of Object.keys(HOSTILE_DB)) {
    await admin.query(values
      ? `ALTER DATABASE "${DB_NAME}" SET ${name} = '${values[name]}'`
      : `ALTER DATABASE "${DB_NAME}" RESET ${name}`);
  }
}
async function setRole(values: Record<string, string> | null): Promise<void> {
  for (const name of Object.keys(HOSTILE_ROLE)) {
    await admin.query(values ? `ALTER ROLE agentgate_app SET ${name} = '${values[name]}'` : `ALTER ROLE agentgate_app RESET ${name}`);
  }
}

async function show(c: Client): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const name of Object.keys(PINNED_SETTINGS)) out[name] = Object.values((await c.query<Record<string, string>>(`SHOW ${name}`)).rows[0]!)[0]!;
  return out;
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 2 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  config = seedConfig();
  await registerAuditKeys(admin, ring);
  tmp = mkdtempSync(join(tmpdir(), 'pactra-pins-'));
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));
});

afterEach(async () => {
  await setDatabase(null);
  await setRole(null);
});

afterAll(async () => {
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

describe('a pinned connection', () => {
  it('reads the pinned values whatever the database, the role and the URL say', async () => {
    await setDatabase(HOSTILE_DB);
    await setRole(HOSTILE_ROLE);
    // Control: an unpinned connection gets the hostile values.
    const plain = new Client({ connectionString: APP_URL });
    await plain.connect();
    try {
      expect((await show(plain))['DateStyle']).toBe('SQL, DMY');
    } finally { await plain.end(); }

    for (const url of [APP_URL, DB_URL, `${APP_URL}?options=${encodeURIComponent('-c DateStyle=Postgres -c TimeZone=America/New_York')}&client_encoding=LATIN1`]) {
      const c = new Client(pinnedConnection(url));
      await c.connect();
      try {
        expect(await show(c)).toEqual(PINNED_SETTINGS);
      } finally { await c.end(); }
    }
  });

  it('search_path is not pinned: the login can\'t create a schema or table to put on it (no CREATE, no TEMP)', async () => {
    const { rows } = await admin.query<Record<string, boolean>>(
      `SELECT has_database_privilege('agentgate_app', current_database(), 'CREATE') AS db_create,
              has_database_privilege('agentgate_app', current_database(), 'TEMP') AS temp,
              has_schema_privilege('agentgate_app', 'public', 'CREATE') AS public_create`);
    expect(rows[0]).toEqual({ db_create: false, temp: false, public_create: false });
  });
});

describe('the running gateway', () => {
  it('reads and writes events the same when the database\'s and its login\'s settings change (before start and while it runs)', async () => {
    const before = await Promise.all([0, 1].map(() => seedRun(admin, config, { state: 'pending_approval', toolName: 'create_pull_request', payload: { n: 'é' } })));
    await setDatabase(HOSTILE_DB); // set before start: the gateway's start-up clean-up only touches its login's settings
    const proxy = new PgProxy({ host: u.hostname, port: Number(u.port || 5432) });
    proxy.passServerClose = true;
    await proxy.start();
    const gw = await startGateway('pins', { ...gatewayEnv(), DATABASE_URL: proxy.url(APP_URL) });
    try {
      // Changed while it runs, by its own login (as an attacker with it could): the pool's next connections get it.
      const app = new Client({ connectionString: APP_URL });
      await app.connect();
      try {
        for (const [name, value] of Object.entries(HOSTILE_ROLE)) await app.query(`ALTER ROLE agentgate_app SET ${name} = '${value}'`);
      } finally { await app.end(); }
      // pg_terminate_backend returns before the connections end. Until the gateway has noticed, a request can be given
      // one of them, and answers 503 (rightly: docs/operations.md, "Database outages").
      const { rows: ended } = await admin.query<{ pid: number }>(
        `SELECT pid, pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'agentgate_app' AND pid <> pg_backend_pid()`);
      expect(ended.length).toBeGreaterThan(0);
      await proxy.noticed(ended.map(r => r.pid));

      const call = async (method: string, path: string, token: string, body?: object) => {
        const res = await fetch(gw.base + path, {
          method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
          body: body ? JSON.stringify(body) : undefined,
        });
        return { status: res.status, json: await res.json().catch(() => ({})) as Record<string, unknown> };
      };
      // Written under those settings: a genuine run must still verify later.
      const p = await call('POST', '/actions', AGENT_TOKEN, {
        idempotency_key: 'pins-1', tool_name: 'create_pull_request',
        payload: { owner: 'octo', repo: 'ok', title: 'Grüße', body: 'b', head: 'feature', base: 'main' },
      });
      expect(p.status).toBe(202);

      const list = await call('GET', '/runs?state=pending_approval&limit=50', APPROVER_TOKEN);
      expect(list.status).toBe(200);
      const body = list.json as { runs: Array<{ correlation_id: string; verified: boolean }>; unverified_hidden: number };
      expect(body.unverified_hidden).toBe(0); // 61d93d4: the genuine runs were hidden
      expect(body.runs.map(r => r.correlation_id).sort()).toEqual([...before.map(r => r.correlationId), p.json['correlation_id']].sort());
      expect(body.runs.every(r => r.verified)).toBe(true);
    } finally {
      await gw.stop();
      await proxy.close();
    }

    // Read back by the owner with pinned settings: every run is genuine (nothing written wrongly).
    await setRole(null);
    await setDatabase(null);
    const pinned = new Pool({ ...pinnedConnection(DB_URL), max: 1 });
    try {
      expect(await recoverRuns(pinned, ring, { apply: false })).toMatchObject({ genuine: 3, junk: 0 });
    } finally { await pinned.end(); }
  });
});
