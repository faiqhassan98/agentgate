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

const PRE032_TAG = 'pactra:test-only-pre032-byte-size';

/**
 * TEST ONLY. Today's code reads audit_events.byte_size (migration 032) on every
 * event read, so it can't write seed data on an older schema as it is. This adds
 * that one column, exactly as 032 defines it (the statement is read from the
 * migration file), tagged so dropPre032ByteSize can tell it from 032's own.
 * Drop it again before applying the real upgrade, so the upgrade runs on the old
 * schema. Refuses if the column already exists.
 */
export async function addPre032ByteSize(pool: Pool): Promise<void> {
  await assertDisposableTestDb(pool);
  const { rows } = await pool.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = 'audit_events' AND column_name = 'byte_size'`);
  if (rows[0]!.n !== 0) throw new Error('audit_events.byte_size already exists: this is not a pre-032 schema');
  const sql = readFileSync(join(MIGRATIONS_DIR, migrationFiles().find(f => f.startsWith('032_'))!), 'utf8');
  const start = sql.indexOf('ALTER TABLE audit_events\n  ADD COLUMN byte_size');
  const end = sql.indexOf('STORED;', start);
  if (start < 0 || end < 0) throw new Error('migration 032: the byte_size column statement was not found');
  await pool.query(sql.slice(start, end + 'STORED;'.length));
  await pool.query(`COMMENT ON COLUMN public.audit_events.byte_size IS '${PRE032_TAG}'`);
}

/** TEST ONLY. Drops the column addPre032ByteSize added; refuses any other byte_size column. */
export async function dropPre032ByteSize(pool: Pool): Promise<void> {
  await assertDisposableTestDb(pool);
  const { rows } = await pool.query<{ tag: string | null }>(
    `SELECT col_description('public.audit_events'::regclass, a.attnum) AS tag
       FROM pg_catalog.pg_attribute a
      WHERE a.attrelid = 'public.audit_events'::regclass AND a.attname = 'byte_size' AND NOT a.attisdropped`);
  if (rows.length !== 1 || rows[0]!.tag !== PRE032_TAG) throw new Error('audit_events.byte_size is not the test-only column');
  await pool.query('ALTER TABLE public.audit_events DROP COLUMN byte_size');
}
