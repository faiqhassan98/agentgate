/**
 * Reading audit events in batches without loading too much at once.
 *
 * The database login can append events, each up to AUDIT_EVENT_MAX_BYTES since
 * migration 032 (any size before it), and events can't be deleted. So a read of
 * many events is done in two steps:
 *   1. locate: the seq_no and byte_size of each wanted event (a few bytes each);
 *   2. load: the events, by seq_no, in queries of at most EVENT_READ_BUDGET_BYTES
 *      (and EVENT_READ_MAX_ROWS) each; an event over the limit comes back without
 *      its variable columns (src/db/sizeLimits.ts), so it is never loaded whole.
 * One query never returns more than the budget, plus one event when a single
 * event is larger than the budget (it can't be: the budget is twice the limit).
 */
import type { Pool, PoolClient } from 'pg';
import {
  AUDIT_EVENT_MAX_BYTES, EVENT_READ_BUDGET_BYTES, EVENT_READ_MAX_ROWS, EVENT_ROW_OVERHEAD_BYTES, eventColumns,
} from '../db/sizeLimits';

type Queryable = Pool | PoolClient;

/** Where an event is, and how many bytes reading it costs. */
export interface EventLoc { seq: number; size: number }

/** Bytes one event costs to read (an oversized one: its fixed columns only). */
export function readCost(size: number): number {
  return EVENT_ROW_OVERHEAD_BYTES + (size > AUDIT_EVENT_MAX_BYTES ? 0 : Math.max(0, size));
}

/** Splits `locs` (in order) into groups of at most `budget` bytes and EVENT_READ_MAX_ROWS rows (at least one row each). */
export function groupByBudget(locs: readonly EventLoc[], budget = EVENT_READ_BUDGET_BYTES): EventLoc[][] {
  const groups: EventLoc[][] = [];
  let cur: EventLoc[] = [];
  let bytes = 0;
  for (const l of locs) {
    const c = readCost(l.size);
    if (cur.length > 0 && (bytes + c > budget || cur.length >= EVENT_READ_MAX_ROWS)) {
      groups.push(cur);
      cur = [];
      bytes = 0;
    }
    cur.push(l);
    bytes += c;
  }
  if (cur.length > 0) groups.push(cur);
  return groups;
}

/** A located row from SQL (bigints arrive as strings). */
export function toLoc(r: { seq_no: string | number; byte_size: string | number | null }): EventLoc {
  return { seq: Number(r.seq_no), size: r.byte_size === null ? 0 : Number(r.byte_size) };
}

/**
 * Locates the events matching `where` (SQL over audit_events, parameters $1..),
 * in seq order (ascending unless `desc`), at most `limit`.
 */
export async function locateEvents(
  db: Queryable, where: string, params: unknown[], opts: { desc?: boolean; limit?: number } = {},
): Promise<EventLoc[]> {
  const { rows } = await db.query<{ seq_no: string; byte_size: string | null }>(
    `SELECT seq_no, byte_size FROM public.audit_events WHERE ${where}
      ORDER BY seq_no ${opts.desc ? 'DESC' : 'ASC'}${opts.limit !== undefined ? ` LIMIT ${Math.max(0, Math.floor(opts.limit))}` : ''}`,
    params);
  return rows.map(toLoc);
}

/** Yields the events at `locs`, group by group, each group in the order of `locs`. */
export async function* loadEventPages<R>(db: Queryable, locs: readonly EventLoc[], budget = EVENT_READ_BUDGET_BYTES): AsyncGenerator<R[]> {
  for (const group of groupByBudget(locs, budget)) {
    const { rows } = await db.query(
      `SELECT ${eventColumns()} FROM public.audit_events WHERE seq_no = ANY($1::bigint[])`, [group.map(l => l.seq)]);
    const bySeq = new Map(rows.map(r => [Number((r as { seq_no: string }).seq_no), r as R]));
    yield group.flatMap(l => { const r = bySeq.get(l.seq); return r === undefined ? [] : [r]; });
  }
}

/** The events at `locs`, in the order of `locs` (loaded in bounded queries). */
export async function loadEventsAt<R>(db: Queryable, locs: readonly EventLoc[]): Promise<R[]> {
  const out: R[] = [];
  for await (const page of loadEventPages<R>(db, locs)) out.push(...page);
  return out;
}

/** locateEvents then loadEventsAt. */
export async function loadEvents<R>(
  db: Queryable, where: string, params: unknown[], opts: { desc?: boolean; limit?: number } = {},
): Promise<R[]> {
  return loadEventsAt<R>(db, await locateEvents(db, where, params, opts));
}
