/**
 * A page of GET /runs?state=pending_approval (or outcome_unknown) from the run
 * index: the entries hinted in that state are ordered in memory (time, then id,
 * exactly as SQL orders them), and only the first few rows are read. Each row read
 * is checked against its hint (state and sort time); a row that changed updates
 * its hint and the page is chosen again, at most `retries` times. If rows keep
 * changing, the page is returned from what was read and marked incomplete.
 */
import { performance } from 'node:perf_hooks';
import type { Pool } from 'pg';
import type { RunIndex } from './index';
import type { HintState } from './classify';
import type { QueueKey, QueueSort } from './store';
import { keyCompare } from './store';
import { rowHint } from './index';

/** Rows read beyond the page, so a few changed ones don't force another read. */
const SLACK = 5;
export const QUEUE_RETRIES = 3;

const usCol = (c: string) => `CASE WHEN isfinite(${c}) THEN (extract(epoch FROM ${c}) * 1000000)::bigint END`;
/** The hint columns, added to the page's own columns (alias ar). */
export const QUEUE_HINT_COLUMNS = `ar.execution_claimed_at IS NOT NULL AS claimed,
  ${usCol('ar.created_at')} AS created_us, ${usCol('ar.updated_at')} AS updated_us, ${usCol('ar.ttl_expires_at')} AS ttl_us`;

export interface QueueRow {
  id: string; current_state: string; claimed: boolean;
  created_us: string | null; updated_us: string | null; ttl_us: string | null;
}

export interface IndexedPage<R> { rows: R[]; more: boolean; incomplete: boolean }

const keyOf = (r: QueueRow, sort: QueueSort): QueueKey | null => {
  const t = sort === 'created_at_asc' ? r.created_us : r.updated_us;
  return t === null ? null : { t: Number(t), id: r.id };
};

export async function indexedPage<R extends QueueRow>(
  pool: Pool, index: RunIndex, state: HintState, sort: QueueSort, after: QueueKey | null, limit: number,
  selectCols: string, retries = QUEUE_RETRIES, timing?: { sortMs: number; fetchMs: number },
): Promise<IndexedPage<R>> {
  const store = index.store;
  const t = timing ?? { sortMs: 0, fetchMs: 0 };
  // Entries whose row times aren't known yet (just added): read them first.
  let t0 = performance.now();
  const unknown = store.select(state, { rowUnknown: true });
  t.sortMs += performance.now() - t0;
  t0 = performance.now();
  if (unknown.length > 0) await index.readRows(unknown);
  t.fetchMs += performance.now() - t0;

  let read: R[] = [];
  for (let attempt = 0; ; attempt++) {
    t0 = performance.now();
    const keys = store.topK(state, sort, after, limit + 1 + SLACK);
    t.sortMs += performance.now() - t0;
    if (keys.length === 0) return { rows: [], more: false, incomplete: false };
    const readStamp = store.nextStamp();
    t0 = performance.now();
    const { rows } = await pool.query<R>(
      `SELECT ${selectCols}, ${QUEUE_HINT_COLUMNS} FROM action_runs ar WHERE ar.id = ANY($1::uuid[])`, [keys.map(k => k.id)]);
    t.fetchMs += performance.now() - t0;
    read = rows;
    const byId = new Map(rows.map(r => [r.id, r]));
    let changed = false;
    for (const k of keys) {
      const r = byId.get(k.id);
      if (r === undefined) { store.removeIfMissing(k.id, readStamp); changed = true; continue; }
      const rk = keyOf(r, sort);
      if (r.current_state !== state || rk === null || rk.t !== k.t) {
        store.applyRow(r.id, rowHint(r), readStamp);
        changed = true;
      }
    }
    if (!changed) {
      return { rows: keys.slice(0, limit).map(k => byId.get(k.id)!), more: keys.length > limit, incomplete: false };
    }
    if (attempt >= retries) break;
  }
  // Rows kept changing: what was read, in true order, marked incomplete.
  const ok = read
    .filter(r => r.current_state === state)
    .map(r => ({ r, k: keyOf(r, sort) }))
    .filter((x): x is { r: R; k: QueueKey } => x.k !== null && (after === null || keyCompare(x.k, after, sort) > 0))
    .sort((a, b) => keyCompare(a.k, b.k, sort));
  return { rows: ok.slice(0, limit).map(x => x.r), more: true, incomplete: true };
}
