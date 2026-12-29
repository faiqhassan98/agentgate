import type { Pool } from 'pg';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { assertDisposableTestDb } from './testDb';

const MIGRATIONS_DIR = join(__dirname, '../../../../migrations');

function migrationFiles(): string[] {
  return readdirSync(MIGRATIONS_DIR).filter(f => f.endsWith('.sql')).sort();
}

/**
 * Drops and recreates the public schema, then applies every migrations/*.sql
 * file in sorted filename order. Used by all integration test suites.
 * Refuses (before dropping anything) unless the pool is connected to a marked,
 * throwaway test database — see testDb.ts.
 *
 * `upTo` (e.g. '025') stops after the migration with that number, for tests of
 * a later migration applied to an older schema (see applyMigration).
 */
export async function resetAndMigrate(pool: Pool, opts: { upTo?: string } = {}): Promise<void> {
  await assertDisposableTestDb(pool);
  await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  // Role settings are cluster-wide and outlive the schema (a suite may have changed
  // agentgate_app's, as an attacker would): start from none; migration 007 sets the timeouts.
  await pool.query(`DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgate_app') THEN
      ALTER ROLE agentgate_app RESET ALL;
      EXECUTE format('ALTER ROLE agentgate_app IN DATABASE %I RESET ALL', current_database());
    END IF;
  END $$`);

  for (const file of migrationFiles()) {
    if (opts.upTo !== undefined && file.slice(0, opts.upTo.length) > opts.upTo) break;
    await pool.query(readFileSync(join(MIGRATIONS_DIR, file), 'utf8'));
  }
}

/** Applies the one migration whose file name starts with `number` (e.g. '026'). */
export async function applyMigration(pool: Pool, number: string): Promise<void> {
  await assertDisposableTestDb(pool);
  const file = migrationFiles().find(f => f.startsWith(`${number}_`));
  if (!file) throw new Error(`no migration ${number}`);
  await pool.query(readFileSync(join(MIGRATIONS_DIR, file), 'utf8'));
}
