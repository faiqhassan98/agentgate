/**
 * Reading audit events without loading too much at once.
 *
 * The database login can append events, each up to AUDIT_EVENT_MAX_BYTES since
 * migration 032 (any size before it), and events can't be deleted. So no read may
 * hold everything it reads, and none may refuse because there is too much:
 *   1. locate: the seq_no and byte_size of the wanted events, LOCATE_PAGE at a time;
 *   2. load: those events, in groups of at most EVENT_READ_BUDGET_BYTES and
 *      EVENT_READ_MAX_ROWS (at least one event), within the process's byte budget
 *      (src/db/byteBudget.ts);
 *   3. each group goes to a synchronous callback, which verifies it and keeps only
 *      what it needs, and is dropped before the next one is loaded.
 *
 * An event over AUDIT_EVENT_MAX_BYTES is loaded without its variable columns
 * (src/db/sizeLimits.ts), so it costs only its fixed columns and never verifies.
 */
import type { Queryable } from './proof';
import { withinBudget } from '../db/byteBudget';
import { withoutJit } from '../db/orderedScan';
import { AUDIT_EVENT_MAX_BYTES, EVENT_READ_BUDGET_BYTES, EVENT_READ_MAX_ROWS, EVENT_ROW_OVERHEAD_BYTES, eventColumns } from '../db/sizeLimits';

/** seqText: the stored seq_no exactly (a junk value past 2^53 doesn't survive Number()). */
export interface EventLoc { seq: number; seqText: string; size: number }

/** Events located per query. */
export const LOCATE_PAGE = 50_000;

/** What loading one event costs: its variable columns (none when oversized) plus the fixed ones. */
export function readCost(size: number): number {
  return EVENT_ROW_OVERHEAD_BYTES + (size > AUDIT_EVENT_MAX_BYTES ? 0 : size);
}

/** Consecutive groups, each within `budget` bytes and EVENT_READ_MAX_ROWS rows, at least one event each. */
export function groupByBudget<L extends { size: number }>(locs: readonly L[], budget = EVENT_READ_BUDGET_BYTES): L[][] {
  const out: L[][] = [];
  let cur: L[] = [];
  let bytes = 0;
  for (const l of locs) {
    const cost = readCost(l.size);
    if (cur.length > 0 && (bytes + cost > budget || cur.length >= EVENT_READ_MAX_ROWS)) {
      out.push(cur);
      cur = [];
      bytes = 0;
    }
    cur.push(l);
    bytes += cost;
  }
  if (cur.length > 0) out.push(cur);
  return out;
}

/** A located event from a query that selected seq_no and byte_size. */
export function toLoc(r: { seq_no: string | number; byte_size: string | number | null }): EventLoc {
  return { seq: Number(r.seq_no), seqText: String(r.seq_no), size: r.byte_size === null ? 0 : Number(r.byte_size) };
}

/**
 * Locates the events matching `where` (SQL over audit_events, parameters $1..),
 * in ascending seq order, at most `limit`.
 */
export async function locateEvents(db: Queryable, where: string, params: unknown[], limit: number): Promise<EventLoc[]> {
  const { rows } = await db.query<{ seq_no: string; byte_size: string | null }>(
    `SELECT seq_no, byte_size FROM public.audit_events WHERE ${where}
      ORDER BY seq_no LIMIT ${Math.max(0, Math.floor(limit))}`,
    params);
  return rows.map(toLoc);
}

/** Loads the events at `locs` group by group, in the order of `locs`, each group handed to `onPage` (see the top). */
export async function forEachEventAt<R>(db: Queryable, locs: readonly EventLoc[], onPage: (rows: R[]) => void): Promise<void> {
  for (const group of groupByBudget(locs)) {
    await withinBudget(db, group.reduce((n, l) => n + readCost(l.size), 0),
      async c => (await c.query(`SELECT ${eventColumns()} FROM public.audit_events WHERE seq_no = ANY($1::bigint[])`, [group.map(l => l.seqText)])).rows,
      rows => {
        const bySeq = new Map(rows.map(r => [String((r as { seq_no: string }).seq_no), r as R]));
        return onPage(group.flatMap(l => { const r = bySeq.get(l.seqText); return r === undefined ? [] : [r]; }));
      });
  }
}

/**
 * Every event matching `where` (SQL over audit_events, parameters $1.., an OR in
 * parentheses), in seq order, page by page. However many match, only one group
 * and one page of locations are held. Events are append-only, so locating in
 * several queries can only add events appended meanwhile.
 */
export function forEachEvent<R>(db: Queryable, where: string, params: unknown[], onPage: (rows: R[]) => void): Promise<void> {
  return forEachPage(db, after =>
    // OFFSET 0: the planner must not see the ORDER BY ... LIMIT while choosing how to find the
    // events (it would walk the whole log in seq order for a run that has few).
    db.query<LocRow>(
      `SELECT seq_no, byte_size FROM (SELECT seq_no, byte_size FROM public.audit_events WHERE ${where} AND seq_no > $${params.length + 1}::bigint OFFSET 0) e
        ORDER BY seq_no LIMIT ${LOCATE_PAGE}`,
      [...params, after]), onPage);
}

/**
 * Every event naming one of these runs, as forEachEvent gives them, for a caller that may
 * ask for hundreds of runs at once (evidence export): one lookup per run. With all of them in
 * one condition (action_run_id = ANY) and no column statistics, PostgreSQL expects each run to
 * have 0.5% of the log, and from about 100 runs on reads all of it instead.
 * OFFSET 0 keeps each lookup apart: without it the subquery is merged into the join, which
 * reads the whole log again.
 */
export function forEachEventOfRuns<R>(db: Queryable, runIds: readonly string[], onPage: (rows: R[]) => void): Promise<void> {
  return forEachPage(db, after =>
    withoutJit<LocRow>(db,
      `SELECT e.seq_no, e.byte_size FROM unnest($1::uuid[]) AS r(id)
         CROSS JOIN LATERAL (SELECT seq_no, byte_size FROM public.audit_events WHERE action_run_id = r.id AND seq_no > $2::bigint OFFSET 0) e
        ORDER BY e.seq_no LIMIT ${LOCATE_PAGE}`,
      [runIds, after]), onPage);
}

interface LocRow { seq_no: string; byte_size: string | null }

/** Locates with `locate` (the next LOCATE_PAGE after a seq_no), and loads, page by page. */
async function forEachPage<R>(db: Queryable, locate: (after: string) => Promise<{ rows: LocRow[] }>, onPage: (rows: R[]) => void): Promise<void> {
  for (let after = '0'; ;) {
    const { rows } = await locate(after);
    await forEachEventAt(db, rows.map(toLoc), onPage);
    if (rows.length < LOCATE_PAGE) return;
    after = String(rows[rows.length - 1]!.seq_no);
  }
}
