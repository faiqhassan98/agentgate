import type { Pool } from 'pg';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { assertDisposableTestDb } from './testDb';

const MIGRATIONS_DIR = join(__dirname, '../../../../migrations');

/**
 * Drops and recreates the public schema, then applies every migrations/*.sql
 * file in sorted filename order. Used by all integration test suites.
 * Refuses (before dropping anything) unless the pool is connected to a marked,
 * throwaway test database — see testDb.ts.
 */
export async function resetAndMigrate(pool: Pool): Promise<void> {
  await assertDisposableTestDb(pool);
  await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');

  const files = readdirSync(MIGRATIONS_DIR)
    .filter(f => f.endsWith('.sql'))
    .sort();

  for (const file of files) {
    const sql = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
    await pool.query(sql);
  }
}
