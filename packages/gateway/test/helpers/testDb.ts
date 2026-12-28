import type { Pool } from 'pg';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseEnv } from 'node:util';

/**
 * Integration tests drop the public schema and change cluster-wide roles
 * (ALTER ROLE agentgate_app PASSWORD …), so they run only against a database
 * that is clearly a throwaway test database:
 *  - its URL comes from TEST_DATABASE_URL, never from DATABASE_URL;
 *  - it isn't the database the shell's DATABASE_URL / DATABASE_ADMIN_URL name;
 *  - its name ends in "_test";
 *  - it carries TEST_DB_MARKER as its database comment, which only the test
 *    container's init script (docker-compose postgres-test) and the CI step set.
 * The check runs before anything is dropped.
 */

/** COMMENT ON DATABASE value that marks a database as safe to wipe. */
export const TEST_DB_MARKER = 'pactra:disposable-test-database';

/** Set by globalSetup when TEST_DATABASE_URL names the shell's own database. */
export const CONFLICT_ENV = 'PACTRA_TEST_DB_CONFLICT';

const HOW_TO =
  'Start the test database with `docker compose up -d postgres-test` (repo root) and set ' +
  'TEST_DATABASE_URL (in the shell, or in packages/gateway/.env.test — see .env.test.example).';

export class TestDbRefused extends Error {
  constructor(reason: string) {
    super(`Refusing to reset the database: ${reason}. ${HOW_TO}`);
    this.name = 'TestDbRefused';
  }
}

/** The only place integration tests get their database URL from. */
export function testDatabaseUrl(env: NodeJS.ProcessEnv = process.env): string {
  const url = env['TEST_DATABASE_URL'];
  if (!url) throw new TestDbRefused('TEST_DATABASE_URL is not set (integration tests never use DATABASE_URL)');
  return url;
}

/**
 * Takes TEST_DATABASE_URL from packages/gateway/.env.test, if the file exists
 * and the variable isn't already set. Nothing else in the file is used, so a
 * DATABASE_URL there can't leak into the tests.
 */
export function loadEnvTest(env: NodeJS.ProcessEnv = process.env, file = join(__dirname, '../../.env.test')): void {
  if (env['TEST_DATABASE_URL'] !== undefined || !existsSync(file)) return;
  const value = parseEnv(readFileSync(file, 'utf8'))['TEST_DATABASE_URL'];
  if (value) env['TEST_DATABASE_URL'] = value;
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** host:port/database of a postgres URL, with loopback names treated as one host. */
function target(url: string): string | null {
  let u: URL;
  try { u = new URL(url); } catch { return null; }
  const host = u.hostname.toLowerCase();
  const db = decodeURIComponent(u.pathname.replace(/^\//, '')) || decodeURIComponent(u.username);
  return `${LOOPBACK.has(host) ? 'loopback' : host}:${u.port || '5432'}/${db}`;
}

/**
 * Checks needing no database: why TEST_DATABASE_URL must not be used, or null.
 * `shell` is the environment before any test changed it.
 */
export function urlConflict(testUrl: string | undefined, shell: { DATABASE_URL?: string; DATABASE_ADMIN_URL?: string }): string | null {
  if (!testUrl) return null;
  const t = target(testUrl);
  if (t === null) return 'TEST_DATABASE_URL is not a valid URL';
  for (const name of ['DATABASE_URL', 'DATABASE_ADMIN_URL'] as const) {
    const other = shell[name];
    if (other && target(other) === t) return `TEST_DATABASE_URL names the same database as ${name}`;
  }
  return null;
}

/**
 * Asks the database itself whether it is a throwaway test database. Throws
 * TestDbRefused (having run nothing but this one SELECT) if it isn't.
 */
export async function assertDisposableTestDb(pool: Pick<Pool, 'query'>, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const conflict = env[CONFLICT_ENV];
  if (conflict) throw new TestDbRefused(conflict);
  const { rows } = await pool.query<{ db: string; marker: string | null }>(
    `SELECT current_database() AS db, shobj_description(d.oid, 'pg_database') AS marker
       FROM pg_database d WHERE d.datname = current_database()`,
  );
  const row = rows[0];
  if (!row) throw new TestDbRefused('could not read the current database');
  if (!row.db.endsWith('_test')) throw new TestDbRefused(`database "${row.db}" doesn't end in "_test"`);
  if (row.marker !== TEST_DB_MARKER) {
    throw new TestDbRefused(`database "${row.db}" isn't marked as a throwaway test database (COMMENT ON DATABASE … IS '${TEST_DB_MARKER}')`);
  }
}
