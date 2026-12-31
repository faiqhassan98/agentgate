/**
 * Today's code against a database without migration 032: every event read selects
 * audit_events.byte_size, so the CLIs check for it first and say what to run,
 * instead of failing on a bare "column does not exist". (The gateway's own startup
 * check is in src/server.ts; npm run migrate runs register-audit-keys only after
 * every migration has been applied.)
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { applyMigration, resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { DIST_DIR } from './helpers/gatewayProcess';
import { makeKeyRing } from '../src/config';
import { PRE_032_PROBLEM, schemaProblem } from '../src/db/sizeLimits';
import { ringProblem } from '../src/audit/keyRegistry';
import { registerAuditKeys } from '../src/cli/register-audit-keys';
import { recoverRuns } from '../src/cli/recover-runs';
import { runVerify } from '../src/cli/verify-chain';
import { runExport } from '../src/cli/export-head';

jest.setTimeout(120_000);

const DB_URL = testDatabaseUrl();
const KEY = 'pre032-k1-audit-key-that-is-32-chars';
const ring = () => makeKeyRing(KEY, 'k1');
const MESSAGE = /apply migration 032 \(npm run migrate\)/;

let admin: Pool;
let tmp = '';

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 2 });
  await resetAndMigrate(admin, { upTo: '031' });
  tmp = mkdtempSync(join(tmpdir(), 'pactra-pre032-'));
});

afterAll(async () => {
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

it('at 031: schemaProblem and ringProblem name migration 032', async () => {
  expect(await schemaProblem(admin)).toBe(PRE_032_PROBLEM);
  expect(await ringProblem(admin, ring())).toMatch(MESSAGE);
});

it('at 031: verify-chain, export-head, register-audit-keys, recover-runs and manage-identity refuse with that message', async () => {
  const v = await runVerify({ databaseUrl: DB_URL, keyRing: ring(), batch: 500, headFile: null });
  expect(v).toMatchObject({ exitCode: 2 });
  expect(v.output).toMatch(MESSAGE);

  const e = await runExport({ databaseUrl: DB_URL, auditHmacKeys: ring(), outPath: join(tmp, 'head.json') });
  expect(e).toMatchObject({ exitCode: 2 });
  expect(e.output).toMatch(MESSAGE);
  expect(readdirSync(tmp)).not.toContain('head.json');

  await expect(registerAuditKeys(admin, ring())).rejects.toThrow(MESSAGE);
  expect((await admin.query('SELECT 1 FROM audit_key_registry')).rowCount).toBe(0);
  await expect(recoverRuns(admin, ring(), { apply: false })).rejects.toThrow(MESSAGE);

  const cli = (args: string[], env: NodeJS.ProcessEnv) => spawnSync(process.execPath, [join(DIST_DIR, 'cli', 'manage-identity.js'), ...args], {
    env: { PATH: process.env['PATH'], DATABASE_ADMIN_URL: DB_URL, ...env }, encoding: 'utf8', timeout: 60_000,
  });
  // With the ring (commands that write identity events), and `list`, which needs none.
  for (const m of [cli(['disable', 'nobody'], { AUDIT_HMAC_KEYS: `k1:${KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1' }), cli(['list'], {})]) {
    expect(m.status).toBe(2);
    expect(m.stderr).toMatch(MESSAGE);
  }
});

it('after 032: no schema problem', async () => {
  await applyMigration(admin, '032');
  expect(await schemaProblem(admin)).toBeNull();
});
