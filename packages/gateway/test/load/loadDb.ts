import { Pool } from 'pg';
import { assertDisposableTestDb, TestDbRefused, urlConflict } from '../helpers/testDb';

/**
 * The load suite (npm run test:load) wipes its database like the integration
 * tests do, and writes millions of rows, so it needs its own throwaway,
 * disk-backed database (docs/operations.md, "Run index load test"):
 *  - its URL comes from LOAD_DATABASE_URL only (never DATABASE_URL or TEST_DATABASE_URL);
 *  - it isn't the database DATABASE_URL, DATABASE_ADMIN_URL or TEST_DATABASE_URL names;
 *  - its name ends in "_test" and it carries the throwaway marker (test/helpers/testDb.ts).
 */
export function loadDatabaseUrl(env: NodeJS.ProcessEnv = process.env): string {
  const url = env['LOAD_DATABASE_URL'];
  if (!url) throw new TestDbRefused('LOAD_DATABASE_URL is not set (the load suite never uses DATABASE_URL or TEST_DATABASE_URL)');
  for (const name of ['DATABASE_URL', 'DATABASE_ADMIN_URL', 'TEST_DATABASE_URL'] as const) {
    const problem = urlConflict(url, { DATABASE_URL: env[name] });
    if (problem === 'TEST_DATABASE_URL is not a valid URL') throw new TestDbRefused('LOAD_DATABASE_URL is not a valid URL');
    if (problem !== null) throw new TestDbRefused(`LOAD_DATABASE_URL names the same database as ${name}`);
  }
  return url;
}

/** Checks the database itself before anything is dropped. */
export async function assertDisposableLoadDb(url: string): Promise<void> {
  const pool = new Pool({ connectionString: url, max: 1 });
  try {
    await assertDisposableTestDb(pool, {});
  } finally {
    await pool.end();
  }
}
