/**
 * rotate-app-login (src/cli/rotate-app-login.ts) against a real database: the
 * owner-run recovery for a compromised agentgate_app login.
 *
 * Threat model: the agentgate_app login, no keys. The login can store session
 * defaults on itself (for every database, or one) that outlive a plain password
 * change; two of them stop every new session before any query runs on it. The
 * command must leave only migration 007's two timeouts, in every database, end
 * every session of the login, and set a password that works.
 */
import { randomUUID } from 'node:crypto';
import { Client, Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { APP_ROLE, rotateAppLogin } from '../src/cli/rotate-app-login';
import { passwordsChecked, requirePasswordChecks } from './helpers/passwordAuth';

jest.setTimeout(60_000);

const DB_URL = testDatabaseUrl();
const DB_NAME = new URL(DB_URL).pathname.slice(1);
let admin: Pool;
let appPw = '';
/** False on a server that doesn't check passwords here (pg_hba.conf 'trust'): see helpers/passwordAuth. */
let checked = true;

const appUrl = (pw = appPw) => { const u = new URL(DB_URL); return `postgres://${APP_ROLE}:${pw}@${u.host}${u.pathname}`; };

async function appClient(pw = appPw): Promise<Client> {
  const c = new Client({ connectionString: appUrl(pw) });
  c.on('error', () => undefined);
  await c.connect();
  return c;
}

async function stored(): Promise<string[]> {
  const { rows } = await admin.query<{ e: string }>(`
    SELECT coalesce(d.datname, '*') || ':' || unnest(s.setconfig) AS e
      FROM pg_db_role_setting s LEFT JOIN pg_database d ON d.oid = s.setdatabase
     WHERE s.setrole = 'agentgate_app'::regrole`);
  return rows.map(r => r.e).sort();
}

async function resetRole(): Promise<void> {
  await admin.query('ALTER ROLE agentgate_app RESET ALL');
  for (const { datname } of (await admin.query<{ datname: string }>(
    `SELECT d.datname FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE s.setrole = 'agentgate_app'::regrole`)).rows) {
    await admin.query(`ALTER ROLE agentgate_app IN DATABASE "${datname}" RESET ALL`);
  }
}

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 2 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${`rotate-probe-${randomUUID()}`}'`);
  checked = await passwordsChecked(DB_URL, APP_ROLE);
  if (!checked) console.warn(`rotateAppLogin: the server at ${new URL(DB_URL).host} does not check passwords (trust); the old-password test will fail and say why`);
});

beforeEach(async () => {
  await resetRole();
  await admin.query(`ALTER ROLE agentgate_app SET statement_timeout = '5s'`);
  await admin.query(`ALTER ROLE agentgate_app SET lock_timeout = '3s'`);
  appPw = `rotate-int-old-${randomUUID()}`;
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${appPw}'`);
});

afterAll(async () => {
  await resetAndMigrate(admin); // leaves the login as migration 007 set it
  await admin.end();
});

describe('rotateAppLogin', () => {
  it('stored defaults in every database are removed and the timeouts restored, as one step with the password', async () => {
    const attacker = await appClient();
    for (const sql of [
      `ALTER ROLE agentgate_app SET local_preload_libraries = 'nope'`,
      `ALTER ROLE agentgate_app SET idle_session_timeout = '1ms'`,
      `ALTER ROLE agentgate_app SET statement_timeout = '1ms'`,
      `ALTER ROLE agentgate_app SET lock_timeout = 0`,
      `ALTER ROLE agentgate_app IN DATABASE postgres SET search_path = nowhere`,
      `ALTER ROLE agentgate_app IN DATABASE "${DB_NAME}" SET statement_timeout = '1ms'`,
    ]) await attacker.query(sql);
    await attacker.end();

    const newPw = `rotate-int-new-${randomUUID()}`;
    const report = await rotateAppLogin(admin, newPw);
    expect(report).toMatchObject({
      role: 'agentgate_app', password_changed: true, timeouts: { statement_timeout: '5s', lock_timeout: '3s' }, prepared_transactions: 0,
    });
    expect(report.settings_removed).toEqual([
      '*:idle_session_timeout', '*:local_preload_libraries', `${DB_NAME}:statement_timeout`, 'postgres:search_path',
    ].sort());
    expect(JSON.stringify(report)).not.toContain(newPw);
    expect(await stored()).toEqual(['*:lock_timeout=3s', '*:statement_timeout=5s']);

    // A plain session on the new password works and has migration 007's values.
    const c = await appClient(newPw);
    try {
      await new Promise(r => setTimeout(r, 100)); // idle longer than the attacker's 1 ms
      const { rows } = await c.query(`SELECT current_setting('statement_timeout') AS st, current_setting('lock_timeout') AS lt,
        current_setting('local_preload_libraries') AS lpl, current_setting('idle_session_timeout') AS ist`);
      expect(rows[0]).toEqual({ st: '5s', lt: '3s', lpl: '', ist: '0' });
    } finally { await c.end(); }
    // The old password doesn't (only testable where the server checks passwords).
    requirePasswordChecks(checked, DB_URL, APP_ROLE);
    await expect(appClient(appPw)).rejects.toThrow(/password authentication failed/);
  });

  it('the stored password is a SCRAM verifier, never the password itself', async () => {
    const newPw = `rotate-int-new-${randomUUID()}`;
    await rotateAppLogin(admin, newPw);
    const { rows } = await admin.query<{ p: string }>(`SELECT rolpassword AS p FROM pg_authid WHERE rolname = 'agentgate_app'`);
    expect(rows[0]!.p).toMatch(/^SCRAM-SHA-256\$4096:/);
    expect(rows[0]!.p).not.toContain(newPw);
  });

  it('every open session of the login is ended (one idle, one inside a transaction that changed its defaults)', async () => {
    const idle = await appClient();
    const busy = await appClient();
    await busy.query('BEGIN');
    await busy.query(`ALTER ROLE agentgate_app SET default_transaction_read_only = on`);
    const newPw = `rotate-int-new-${randomUUID()}`;
    const report = await rotateAppLogin(admin, newPw);
    expect(report.sessions_ended).toBe(2);
    await expect(idle.query('SELECT 1')).rejects.toThrow();
    await expect(busy.query('COMMIT')).rejects.toThrow();
    await idle.end().catch(() => undefined);
    await busy.end().catch(() => undefined);
    // The uncommitted change never landed, and nothing else is stored.
    expect(await stored()).toEqual(['*:lock_timeout=3s', '*:statement_timeout=5s']);
    const { rows } = await admin.query(`SELECT count(*)::int AS n FROM pg_stat_activity WHERE usename = 'agentgate_app'`);
    expect(rows[0].n).toBe(0);
  });

  it('a login that was NOLOGIN (an earlier run that stopped half-way) can log in again', async () => {
    await admin.query('ALTER ROLE agentgate_app NOLOGIN');
    const newPw = `rotate-int-new-${randomUUID()}`;
    await rotateAppLogin(admin, newPw);
    const c = await appClient(newPw);
    await c.end();
  });

  it('nothing stored but the timeouts: nothing reported removed; the password still changes', async () => {
    const newPw = `rotate-int-new-${randomUUID()}`;
    const report = await rotateAppLogin(admin, newPw);
    expect(report.settings_removed).toEqual([]);
    expect(report.sessions_ended).toBe(0);
    const c = await appClient(newPw);
    await c.end();
  });

  it('tuned timeouts are set back to migration 007\'s values (re-apply your tuning after)', async () => {
    await admin.query(`ALTER ROLE agentgate_app SET statement_timeout = '30s'`);
    await rotateAppLogin(admin, `rotate-int-new-${randomUUID()}`);
    expect(await stored()).toEqual(['*:lock_timeout=3s', '*:statement_timeout=5s']);
  });

  it('refuses to run as the app login itself (nothing changes)', async () => {
    const appAdmin = new Pool({ connectionString: appUrl(), max: 1 });
    try {
      await expect(rotateAppLogin(appAdmin, `rotate-int-new-${randomUUID()}`)).rejects.toMatchObject({ stage: 'check' });
    } finally { await appAdmin.end(); }
    const c = await appClient();
    await c.end();
  });
});
