/**
 * Restores a legacy fixture (test/fixtures/legacy/<era>.sql, written by a real
 * older gateway: scripts/generate-legacy-fixtures.sh) into the throwaway test
 * database, then applies every later migration, as an upgrade would.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { Pool } from 'pg';
import { applyMigration } from './migrate';
import { assertDisposableTestDb } from './testDb';

export type LegacyEra = 'pre026' | 'pre028';
const LAST: Record<LegacyEra, number> = { pre026: 25, pre028: 27 };

/** Restores the fixture (migrations up to 025 or 027 and the old gateway's rows). */
export async function restoreLegacy(admin: Pool, era: LegacyEra): Promise<void> {
  await assertDisposableTestDb(admin);
  await admin.query('DROP SCHEMA public CASCADE');
  await admin.query(`DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgate_app') THEN
      ALTER ROLE agentgate_app RESET ALL;
      EXECUTE format('ALTER ROLE agentgate_app IN DATABASE %I RESET ALL', current_database());
    END IF;
  END $$`);
  await admin.query(readFileSync(join(__dirname, '..', 'fixtures', 'legacy', `${era}.sql`), 'utf8'));
  await admin.query(`SELECT pg_catalog.set_config('search_path', '"$user", public', false)`);
}

/** Applies every migration after the fixture's, in order. */
export async function upgradeLegacy(admin: Pool, era: LegacyEra): Promise<void> {
  const dir = join(__dirname, '../../../../migrations');
  const numbers = readdirSync(dir).filter(f => f.endsWith('.sql')).map(f => f.slice(0, 3)).sort();
  for (const n of numbers) if (Number(n) > LAST[era]) await applyMigration(admin, n);
}
