import type { Pool } from 'pg';

/**
 * Runs SQL that would violate DB triggers by bypassing BEFORE triggers via
 * SET LOCAL session_replication_role = replica (requires superuser).
 * Use only for test SETUP that cannot go through normal application paths;
 * never use for assertion steps (those must remain unchanged).
 */
export async function adminSeed(pool: Pool, sql: string, params: unknown[] = []): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL session_replication_role = replica');
    await client.query(sql, params);
    await client.query('COMMIT');
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  } finally {
    client.release();
  }
}
