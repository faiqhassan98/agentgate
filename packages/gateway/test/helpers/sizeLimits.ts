/**
 * Helpers for the size limits of migration 032.
 *
 * withoutSizeLimits: what the database login could write BEFORE migration 032
 * (an audit event of any size, a key id of any length, ...). Drops the
 * migration's NOT VALID checks, runs fn, and adds them back exactly as they
 * were (still NOT VALID, so the rows written stay: as after a real upgrade).
 *
 * recording: a Queryable that measures what each query returned (JSON size of
 * the rows), to show a read never loaded an oversized row.
 */
import type { Pool, QueryResultRow } from 'pg';
import { assertDisposableTestDb } from './testDb';

export const SIZE_CHECKS = [
  ['audit_events', 'chk_audit_events_byte_size'],
  ['action_runs', 'chk_action_runs_catalog_version_size'],
  ['action_runs', 'chk_action_runs_key_id_size'],
  ['action_runs', 'chk_action_runs_payload_size'],
  ['action_runs', 'chk_action_runs_execution_result_size'],
  ['quorum_votes', 'chk_quorum_votes_size'],
] as const;

export async function withoutSizeLimits<T>(admin: Pool, fn: () => Promise<T>): Promise<T> {
  await assertDisposableTestDb(admin);
  const defs: Array<{ table: string; name: string; def: string }> = [];
  for (const [table, name] of SIZE_CHECKS) {
    const { rows } = await admin.query<{ def: string }>(
      'SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conname = $1 AND conrelid = $2::regclass', [name, table]);
    if (!rows[0]) throw new Error(`no constraint ${name}`);
    defs.push({ table, name, def: rows[0].def });
    await admin.query(`ALTER TABLE ${table} DROP CONSTRAINT ${name}`);
  }
  try {
    return await fn();
  } finally {
    for (const d of defs) {
      const def = d.def.endsWith('NOT VALID') ? d.def : `${d.def} NOT VALID`;
      await admin.query(`ALTER TABLE ${d.table} ADD CONSTRAINT ${d.name} ${def}`);
    }
  }
}

export interface Recorded { queries: number; maxBytes: number; totalBytes: number }

/** Wraps pool.query; rows are measured as JSON (a value never loaded can't be counted). */
export function recording(pool: Pool): { db: Pool; stats: Recorded } {
  const stats: Recorded = { queries: 0, maxBytes: 0, totalBytes: 0 };
  const query = (async (text: string, params?: unknown[]) => {
    const res = await pool.query<QueryResultRow>(text, params);
    const bytes = Buffer.byteLength(JSON.stringify(res.rows ?? []));
    stats.queries++;
    stats.maxBytes = Math.max(stats.maxBytes, bytes);
    stats.totalBytes += bytes;
    return res;
  }) as unknown as Pool['query'];
  return { db: new Proxy(pool, { get: (t, k) => (k === 'query' ? query : Reflect.get(t, k)) }) as Pool, stats };
}
