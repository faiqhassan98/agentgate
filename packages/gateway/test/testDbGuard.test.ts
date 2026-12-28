/**
 * Unit tests for the integration-test database guard (test/helpers/testDb.ts).
 * No database: a fake pool records every query, so we can prove a refusal
 * issues nothing but the one read-only SELECT — no DROP, no ALTER.
 */
import { readFileSync, readdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  assertDisposableTestDb, testDatabaseUrl, urlConflict, loadEnvTest,
  TEST_DB_MARKER, CONFLICT_ENV, TestDbRefused,
} from './helpers/testDb';
import { resetAndMigrate } from './helpers/migrate';

function fakePool(row: { db: string; marker: string | null } | undefined) {
  const queries: string[] = [];
  const pool = {
    queries,
    query: async (sql: string) => {
      queries.push(sql);
      if (/current_database\(\)/.test(sql)) return { rows: row ? [row] : [] };
      return { rows: [] };
    },
  };
  return pool;
}

const MARKED = { db: 'agentgate_test', marker: TEST_DB_MARKER };
const isWrite = (q: string) => /\b(DROP|ALTER|CREATE|DELETE|TRUNCATE|INSERT|UPDATE)\b/i.test(q);

describe('testDatabaseUrl', () => {
  it('reads TEST_DATABASE_URL', () => {
    expect(testDatabaseUrl({ TEST_DATABASE_URL: 'postgres://x@h:5433/a_test' })).toBe('postgres://x@h:5433/a_test');
  });

  it('throws with how-to when TEST_DATABASE_URL is missing, even if DATABASE_URL is set', () => {
    expect(() => testDatabaseUrl({ DATABASE_URL: 'postgres://x@h:5432/agentgate_test' })).toThrow(TestDbRefused);
    expect(() => testDatabaseUrl({})).toThrow(/TEST_DATABASE_URL is not set.*docker compose up -d postgres-test/s);
  });
});

describe('urlConflict', () => {
  const T = 'postgres://postgres:pw@127.0.0.1:5433/agentgate_test';

  it('no conflict for a separate server', () => {
    expect(urlConflict(T, { DATABASE_URL: 'postgres://u:p@127.0.0.1:5432/agentgate_test' })).toBeNull();
    expect(urlConflict(T, {})).toBeNull();
  });

  it('refuses the same host/port/db as DATABASE_URL, whatever the credentials or loopback spelling', () => {
    expect(urlConflict(T, { DATABASE_URL: 'postgres://agentgate_app:other@localhost:5433/agentgate_test' }))
      .toMatch(/same database as DATABASE_URL/);
  });

  it('refuses the same database as DATABASE_ADMIN_URL', () => {
    expect(urlConflict(T, { DATABASE_ADMIN_URL: 'postgresql://postgres:x@127.0.0.1:5433/agentgate_test?sslmode=disable' }))
      .toMatch(/same database as DATABASE_ADMIN_URL/);
  });

  it('treats a missing port as 5432', () => {
    expect(urlConflict('postgres://a@db/agentgate_test', { DATABASE_URL: 'postgres://b@db:5432/agentgate_test' }))
      .toMatch(/DATABASE_URL/);
  });

  it('refuses an unparseable TEST_DATABASE_URL', () => {
    expect(urlConflict('not a url', {})).toMatch(/not a valid URL/);
  });
});

describe('assertDisposableTestDb', () => {
  it('passes for a database named *_test with the marker', async () => {
    const pool = fakePool(MARKED);
    await expect(assertDisposableTestDb(pool as never, {})).resolves.toBeUndefined();
    expect(pool.queries).toHaveLength(1);
    expect(isWrite(pool.queries[0]!)).toBe(false);
  });

  it.each([
    ['name not ending in _test', { db: 'agentgate', marker: TEST_DB_MARKER }, /doesn't end in "_test"/],
    ['missing marker', { db: 'agentgate_test', marker: null }, /isn't marked/],
    ['wrong marker', { db: 'agentgate_test', marker: 'something else' }, /isn't marked/],
    ['no row', undefined, /could not read/],
  ])('refuses: %s, issuing no write', async (_label, row, msg) => {
    const pool = fakePool(row);
    await expect(assertDisposableTestDb(pool as never, {})).rejects.toThrow(msg);
    expect(pool.queries.filter(isWrite)).toEqual([]);
  });

  it('refuses without querying when globalSetup recorded a DATABASE_URL conflict', async () => {
    const pool = fakePool(MARKED);
    await expect(assertDisposableTestDb(pool as never, { [CONFLICT_ENV]: 'TEST_DATABASE_URL names the same database as DATABASE_URL' }))
      .rejects.toThrow(/same database as DATABASE_URL/);
    expect(pool.queries).toEqual([]);
  });
});

describe('resetAndMigrate runs the guard first', () => {
  const saved = process.env[CONFLICT_ENV];
  afterEach(() => { if (saved === undefined) delete process.env[CONFLICT_ENV]; else process.env[CONFLICT_ENV] = saved; });

  it.each([
    ['unmarked', { db: 'agentgate_test', marker: null }],
    ['dev name', { db: 'agentgate', marker: TEST_DB_MARKER }],
  ])('%s database: rejects with no DROP issued', async (_l, row) => {
    delete process.env[CONFLICT_ENV];
    const pool = fakePool(row);
    await expect(resetAndMigrate(pool as never)).rejects.toThrow(TestDbRefused);
    expect(pool.queries.filter(isWrite)).toEqual([]);
  });

  it('marked test database: the DROP comes after the check', async () => {
    delete process.env[CONFLICT_ENV];
    const pool = fakePool(MARKED);
    await resetAndMigrate(pool as never);
    expect(pool.queries[0]).toMatch(/current_database\(\)/);
    expect(pool.queries[1]).toMatch(/^DROP SCHEMA public CASCADE/);
  });
});

describe('loadEnvTest', () => {
  const dir = mkdtempSync(join(tmpdir(), 'envtest-'));
  const file = join(dir, '.env.test');
  writeFileSync(file, 'DATABASE_URL=postgres://a@127.0.0.1:5432/dev\nTEST_DATABASE_URL=postgres://a@127.0.0.1:5433/x_test\nOTHER=1\n');

  it('takes only TEST_DATABASE_URL from the file', () => {
    const env: NodeJS.ProcessEnv = {};
    loadEnvTest(env, file);
    expect(env).toEqual({ TEST_DATABASE_URL: 'postgres://a@127.0.0.1:5433/x_test' });
  });

  it('an already-set TEST_DATABASE_URL wins', () => {
    const env: NodeJS.ProcessEnv = { TEST_DATABASE_URL: 'postgres://shell@h:5433/y_test' };
    loadEnvTest(env, file);
    expect(env['TEST_DATABASE_URL']).toBe('postgres://shell@h:5433/y_test');
  });

  it('a missing file changes nothing', () => {
    const env: NodeJS.ProcessEnv = {};
    loadEnvTest(env, join(dir, 'missing'));
    expect(env).toEqual({});
  });
});

describe('static: integration tests never read DATABASE_URL', () => {
  // Every .ts under test/ and test/helpers/, except this file (it holds the
  // pattern) and globalSetup.ts, which reads the shell's DATABASE_URL only to
  // refuse a TEST_DATABASE_URL that names the same database.
  const files = [
    ...readdirSync(__dirname).filter(f => f.endsWith('.ts')),
    ...readdirSync(join(__dirname, 'helpers')).filter(f => f.endsWith('.ts')).map(f => `helpers/${f}`),
  ].filter(f => f !== 'testDbGuard.test.ts' && f !== 'helpers/globalSetup.ts');

  it('found the test files', () => {
    expect(files.filter(f => f.includes('.integration.')).length).toBeGreaterThanOrEqual(26);
  });

  it.each(files)('%s only ever assigns process.env.DATABASE_URL', (f) => {
    const src = readFileSync(join(__dirname, f), 'utf8');
    // Every mention of process.env.DATABASE_URL / ['DATABASE_URL'] must be the
    // left side of an assignment (configuring the app under test) or a delete.
    const mentions = src.split('\n').filter(l => /process\.env(\.DATABASE_URL\b|\[['"]DATABASE_URL['"]\])/.test(l));
    for (const line of mentions) {
      expect(line).toMatch(/^\s*(delete\s+)?process\.env(\.DATABASE_URL|\[['"]DATABASE_URL['"]\])\s*(=[^=]|;)/);
    }
  });
});
