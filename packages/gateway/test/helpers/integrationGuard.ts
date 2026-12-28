import { Pool } from 'pg';
import { assertDisposableTestDb, loadEnvTest, testDatabaseUrl } from './testDb';

/**
 * setupFilesAfterEnv for every jest run. Unit suites: nothing happens and no
 * database is needed. Integration suites (*.integration.test.ts), however they
 * are started (the whole run or one file on its own): before the suite's own
 * hooks, check that TEST_DATABASE_URL is a throwaway test database.
 * resetAndMigrate checks again before it drops anything.
 */
const testPath = expect.getState().testPath ?? '';

if (testPath.endsWith('.integration.test.ts')) {
  // Synchronously, so the suite's top-level testDatabaseUrl() sees it.
  loadEnvTest();
  beforeAll(async () => {
    const pool = new Pool({ connectionString: testDatabaseUrl(), max: 1 });
    try {
      await assertDisposableTestDb(pool);
    } finally {
      await pool.end();
    }
  });
}
