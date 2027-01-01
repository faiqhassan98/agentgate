import { performance } from 'node:perf_hooks';
import express from 'express';
import type { Pool } from 'pg';
import { orderedScan } from '../db/orderedScan';
import { shielded, throwIfAbandoned } from '../db/readAbort';
import { requireRole } from '../auth/middleware';
import type { ToolCatalog } from '../tools/registry';
import { resolveTarget } from '../tools/target';
import type { KeyRing } from '../config';
import type { ChainedEvent } from '../audit/chain';
import {
  attempt, ChainProof, loadBindingCutoff, PROOF_EVENT_TYPES, reportRowMismatch, reportUnproven, viewRun, viewRowColumns,
  type Proof, type RunView, type ViewRow,
} from '../audit/proof';
import { checkProposals, WALK_MAX } from '../audit/proposals';
import type { RunIndex } from '../runIndex';
import { computeHidden, HiddenCache } from '../runIndex/hidden';
import { indexedPage, QUEUE_HINT_COLUMNS, QUEUE_RETRIES, type QueueRow } from '../runIndex/queue';
import { keyCompare, type QueueKey, type QueueSort } from '../runIndex/store';

const VALID_STATES = new Set([
  'proposed', 'pending_approval', 'approved', 'executing',
  'executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown',
]);

const CURSOR_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_SORTS = new Set(['created_at_asc', 'updated_at_desc']);

interface RunsCursor { created_at: string; id: string }

function decodeCursor(raw: string): RunsCursor | null {
  try {
    const json = Buffer.from(raw, 'base64url').toString('utf8');
    const parsed = JSON.parse(json) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    const p = parsed as Record<string, unknown>;
    if (typeof p['created_at'] !== 'string') return null;
    if (typeof p['id'] !== 'string') return null;
    if (!CURSOR_ID_RE.test(p['id'] as string)) return null;
    if (isNaN(Date.parse(p['created_at'] as string))) return null;
    return { created_at: p['created_at'] as string, id: p['id'] as string };
  } catch {
    return null;
  }
}

// created_at_pg is the raw PostgreSQL timestamp text (e.g. "2024-01-01 12:00:00.123456+00"),
// preserving microsecond precision that would be lost via Date.toISOString().
function encodeCursor(created_at_pg: string, id: string): string {
  return Buffer.from(JSON.stringify({ created_at: created_at_pg, id })).toString('base64url');
}

/** A page's runs as their verified audit events describe them, and each one's target (from its proposed payload). */
type PageView = { view: Proof<RunView>; target: string | null };

async function viewPage(pool: Pool, keys: KeyRing<string>, catalog: ToolCatalog, rows: ViewRow[]): Promise<Map<string, PageView>> {
  const out = new Map<string, PageView>();
  if (rows.length === 0) return out;
  const chain = new ChainProof(pool, keys, { step: 'runs_list' });
  // A payload is only needed for its target, worked out as each event is verified; it is
  // not kept, so a page costs little whatever its runs propose.
  const targets = new Map<ChainedEvent, string | null>();
  const [cutoff, events] = await Promise.all([
    loadBindingCutoff(pool),
    // Only the event types a proof reads (a run can have any number of detail_viewed events).
    chain.verifiedEvents('action_run_id = ANY($1::uuid[]) AND event_type = ANY($2::text[])', [rows.map(r => r.id), PROOF_EVENT_TYPES],
      e => {
        const slim: ChainedEvent = { ...e, payloadRedacted: undefined };
        if (e.eventType === 'proposed') targets.set(slim, resolveTarget(catalog.lookup(e.toolName), e.payloadRedacted));
        return slim;
      }),
  ]);
  const byRun = new Map<string, ChainedEvent[]>();
  for (const e of events) {
    const list = byRun.get(e.actionRunId ?? '');
    if (list) list.push(e); else byRun.set(e.actionRunId ?? '', [e]);
  }
  for (const row of rows) {
    const v = await attempt(async () => viewRun(chain, row, byRun.get(row.id) ?? [], cutoff));
    if (!v.ok) reportUnproven('runs_list', row, v.check, v.detail);
    else reportRowMismatch('runs_list', row, v.value.mismatches);
    out.set(row.id, { view: v, target: v.ok ? targets.get(v.value.proposal.event) ?? null : null });
  }
  return out;
}

/**
 * Rows the database login inserted (no verified proposed event, src/audit/proposals.ts)
 * are hidden from the lists by default and counted instead, so an approver finds the
 * genuine runs on page 1 however many junk rows sort before them.
 *
 * Per request, at most RUNS_CHECK_BUDGET runs are checked for the first time
 * (each instance remembers the answer, so a run is checked once). When the
 * budget runs out before a page is full the page stops early (scan_stopped_early,
 * next_cursor continues from there) and the count is a lower bound
 * (unverified_hidden_exact: false).
 */
export const RUNS_CHECK_BUDGET = 20_000;
/**
 * Rows read per step of a page walk (ids and sort keys only): the first step reads
 * PAGE_WALK_CHUNK, each later one four times more, up to PAGE_WALK_CHUNK_MAX. A page of
 * genuine runs costs one small query; a long run of junk costs a few large ones.
 */
const PAGE_WALK_CHUNK = 500;
const PAGE_WALK_CHUNK_MAX = 20_000;
/** The count of hidden rows per state set is kept this long (many approvers poll the same list). */
export const HIDDEN_COUNT_TTL_MS = 10_000;

interface Walked { id: string; correlation_id: string; k: string; us: string | null }
interface HiddenCount { hidden: number; exact: boolean; /** Rows not yet told apart. */ unchecked: number; at: number }
const hiddenCounts = new Map<string, HiddenCount>();
/** Counts being computed, shared by concurrent requests for the same states (so not ended when one of their clients leaves). */
const hiddenCountsInFlight = new Map<string, Promise<HiddenCount>>();
/** Test-only. */
export function resetHiddenCounts_TEST_ONLY(): void {
  hiddenCounts.clear(); hiddenCountsInFlight.clear(); indexedHidden = new WeakMap();
}
const countKey = (states: string[]) => [...states].sort().join(',');

/**
 * The next `n` rows (ids, correlation ids, sort keys) after `cursor` in the
 * list's order: one index range per state (action_runs_state_created /
 * action_runs_state_updated), merged.
 */
async function walkChunk(pool: Pool, states: string[], sort: string, cursor: RunsCursor | null, n: number): Promise<Walked[]> {
  const col = sort === 'updated_at_desc' ? 'updated_at' : 'created_at';
  const dir = sort === 'updated_at_desc' ? 'DESC' : 'ASC';
  const op = sort === 'updated_at_desc' ? '<' : '>';
  const params: unknown[] = [];
  const cur = cursor ? (params.push(cursor.created_at, cursor.id), `AND (${col}, id) ${op} ($1::timestamptz, $2::uuid)`) : '';
  const branches = states.map(st => {
    params.push(st);
    return `(SELECT id, correlation_id, ${col}::text AS k, ${col} AS ts FROM action_runs
              WHERE current_state = $${params.length} ${cur} ORDER BY ${col} ${dir}, id ${dir} LIMIT ${n})`;
  });
  const { rows } = await orderedScan<Walked>(pool,
    `SELECT id, correlation_id, k, ${usOf('ts')} AS us FROM (${branches.join(' UNION ALL ')}) w ORDER BY ts ${dir}, id ${dir} LIMIT ${n}`, params);
  return rows;
}

const usOf = (c: string) => `CASE WHEN isfinite(${c}) THEN (extract(epoch FROM ${c}) * 1000000)::bigint END`;

interface WalkPage {
  /** Up to limit + 1 runs with a verified proposal, in list order. */
  picked: Walked[];
  /** The last row checked (null: none). The list is known only up to here unless reachedEnd. */
  last: Walked | null;
  stoppedEarly: boolean;
  reachedEnd: boolean;
  junkSeen: number;
  budgetLeft: number;
}

/** Walks the list in order (ids and sort keys), keeping rows with a verified proposal. */
async function walkPage(pool: Pool, keys: KeyRing<string>, states: string[], sort: string, cursor: RunsCursor | null, limit: number): Promise<WalkPage> {
  let budget = RUNS_CHECK_BUDGET;
  const picked: Walked[] = [];
  let last: Walked | null = null;
  let at = cursor;
  let size = PAGE_WALK_CHUNK;
  let junkSeen = 0;
  let reachedEnd = false;
  let stoppedEarly = false;
  for (;;) {
    throwIfAbandoned();
    const chunk = await walkChunk(pool, states, sort, at, size);
    if (chunk.length === 0) { reachedEnd = true; break; }
    const { verdict, checked } = await checkProposals(pool, keys, chunk, { site: 'runs_list', budget });
    budget -= checked;
    let i = 0;
    for (; i < chunk.length; i++) {
      const r = chunk[i]!;
      const v = verdict.get(r.id);
      if (v === undefined) { stoppedEarly = true; break; }
      last = r;
      if (v) picked.push(r); else junkSeen++;
      if (picked.length > limit) break;
    }
    if (stoppedEarly || picked.length > limit) break;
    if (chunk.length < size) { reachedEnd = true; break; }
    at = { created_at: chunk[chunk.length - 1]!.k, id: chunk[chunk.length - 1]!.id };
    size = Math.min(size * 4, PAGE_WALK_CHUNK_MAX);
  }
  return { picked, last, stoppedEarly, reachedEnd, junkSeen, budgetLeft: Math.max(budget, 0) };
}

/** How many rows in `states` have no verified proposal (kept HIDDEN_COUNT_TTL_MS). */
async function hiddenCount(pool: Pool, keys: KeyRing<string>, states: string[], budget: number): Promise<HiddenCount> {
  const key = countKey(states);
  const known = hiddenCounts.get(key);
  if (known && performance.now() - known.at < HIDDEN_COUNT_TTL_MS) return known;
  const running = hiddenCountsInFlight.get(key);
  if (running) return running;
  const p = shielded(() => countHidden(pool, keys, states, budget, key)).finally(() => hiddenCountsInFlight.delete(key));
  hiddenCountsInFlight.set(key, p);
  return p;
}

async function countHidden(pool: Pool, keys: KeyRing<string>, states: string[], budget: number, key: string): Promise<HiddenCount> {
  const { rows: idRows } = await orderedScan<{ id: string }>(pool,
    `SELECT r.id FROM unnest($1::text[]) AS s(state)
      CROSS JOIN LATERAL (SELECT id FROM action_runs WHERE current_state = s.state ORDER BY created_at, id LIMIT ${WALK_MAX + 1}) r
      LIMIT ${WALK_MAX + 1}`, [states]);
  // The verdict depends on the run id only (src/audit/proposals.ts).
  const rows = idRows.map(r => ({ id: r.id, correlation_id: '' }));
  const { verdict } = await checkProposals(pool, keys, rows.slice(0, WALK_MAX), { site: 'runs_list', budget });
  let hidden = 0;
  let unknown = 0;
  for (const r of rows.slice(0, WALK_MAX)) {
    const v = verdict.get(r.id);
    if (v === false) hidden++;
    else if (v === undefined) unknown++;
  }
  const out = { hidden, exact: unknown === 0 && rows.length <= WALK_MAX, unchecked: unknown, at: performance.now() };
  hiddenCounts.set(key, out);
  return out;
}

/**
 * The lists served from the run index (src/runIndex): one state, exactly, and
 * without include_unverified. Every other list (History) keeps the walk.
 */
export const INDEXED_LISTS: ReadonlySet<string> = new Set(['pending_approval', 'outcome_unknown']);

/**
 * The queue's hidden count stops counting rows at (entries hinted to the state +
 * this): at it the response gives a lower bound, marked inexact ("N+"). So a request's cost grows with genuine runs, not junk.
 */
export const HIDDEN_COUNT_CAP_OVER_HINTED = 10_000;

/** The hidden counts of the lists served from a run index (src/runIndex/hidden.ts), each kept HIDDEN_COUNT_TTL_MS. */
let indexedHidden = new WeakMap<RunIndex, HiddenCache>();
function hiddenCacheOf(index: RunIndex): HiddenCache {
  let c = indexedHidden.get(index);
  if (c === undefined) { c = new HiddenCache(HIDDEN_COUNT_TTL_MS); indexedHidden.set(index, c); }
  return c;
}

/** A cursor's time as exact microseconds (PostgreSQL parses its own text). */
async function cursorUs(pool: Pool, ts: string): Promise<number> {
  const { rows } = await pool.query<{ us: string | null }>(
    `SELECT CASE WHEN isfinite($1::timestamptz) THEN (extract(epoch FROM $1::timestamptz) * 1000000)::bigint END AS us`, [ts]);
  const us = rows[0]?.us;
  if (us === null || us === undefined) throw Object.assign(new Error('cursor time is not finite'), { status: 400 });
  return Number(us);
}

/**
 * A cursor before every run in the list's order: an incomplete page that showed
 * nothing still returns a next_cursor (the database sets created_at and
 * updated_at, migration 029, so no row is earlier than 1970 or later than 9999).
 */
function startCursor(sort: QueueSort): string {
  return sort === 'created_at_asc'
    ? encodeCursor('1970-01-01 00:00:00+00', '00000000-0000-0000-0000-000000000000')
    : encodeCursor('9999-12-31 23:59:59.999999+00', 'ffffffff-ffff-ffff-ffff-ffffffffffff');
}

export interface RunsRouterOptions {
  runIndex?: RunIndex;
  /** Re-reads of a queue page whose rows changed under it (QUEUE_RETRIES). */
  queueRetries?: number;
  /** Test hook (load suite): where an indexed list request spent its time. */
  onQueueTiming?: (t: QueueTiming) => void;
}

/** Milliseconds per step of a list served from the run index. */
export interface QueueTiming {
  freshenMs: number;
  /** Choosing the page's keys in memory (all attempts). */
  sortMs: number;
  /** Reading the page's rows (all attempts, and rows whose times weren't known yet). */
  fetchMs: number;
  /** The hidden count (cold or cached). */
  countMs: number;
  /** Proving the page's runs from their audit events. */
  proofMs: number;
  totalMs: number;
}

export function runsRouter(pool: Pool, catalog: ToolCatalog, auditKeys: KeyRing<string>, opts: RunsRouterOptions = {}): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const tRequest = performance.now();
      let timing: QueueTiming | undefined;
      const q = req.query as Record<string, string | undefined>;
      const stateRaw  = q['state']  ?? 'pending_approval';
      const limitRaw  = q['limit'];
      const cursorRaw = q['cursor'];
      const sortRaw   = q['sort']   ?? 'created_at_asc';

      // Parse comma-separated state values
      const states = stateRaw.includes(',')
        ? [...new Set(stateRaw.split(',').map(s => s.trim()).filter(s => s.length > 0))]
        : [stateRaw];

      if (states.length === 0) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'state',
          detail: 'at least one state value is required',
        });
        return;
      }

      const invalidState = states.find(s => !VALID_STATES.has(s));
      if (invalidState !== undefined) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'state',
          detail: `invalid value "${invalidState}"; must be one of: ${[...VALID_STATES].join(', ')}`,
        });
        return;
      }

      if (!VALID_SORTS.has(sortRaw)) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'sort',
          detail: `must be one of: ${[...VALID_SORTS].join(', ')}`,
        });
        return;
      }

      const includeRaw = q['include_unverified'] ?? 'false';
      if (includeRaw !== 'true' && includeRaw !== 'false') {
        res.status(400).json({ error: 'INVALID_FIELD', field: 'include_unverified', detail: 'must be true or false' });
        return;
      }
      const includeUnverified = includeRaw === 'true';

      const limitNum = limitRaw !== undefined ? parseInt(limitRaw, 10) : 25;
      if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 100) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'limit',
          detail: 'must be an integer between 1 and 100',
        });
        return;
      }

      let cursor: RunsCursor | null = null;
      if (cursorRaw !== undefined) {
        cursor = decodeCursor(cursorRaw);
        if (cursor === null) {
          res.status(400).json({
            error: 'INVALID_FIELD',
            field: 'cursor',
            detail: 'undecodable or invalid cursor',
          });
          return;
        }
      }

      type RunRow = ViewRow & {
        created_at: Date; updated_at: Date;
        created_at_pg: string; // raw PG text with µs precision, used for the cursor
        updated_at_pg: string;
      };

      // The row is only the index (the state filter and the order). What the list shows
      // about a run comes from its verified audit events (viewPage); a run they don't
      // prove, or whose row disagrees with them, is marked verified: false.
      const selectCols = `${viewRowColumns('ar')},
                  ar.created_at, ar.updated_at,
                  ar.created_at::text AS created_at_pg, ar.updated_at::text AS updated_at_pg`;

      let page: RunRow[];
      let nextCursor: string | null;
      let hidden: HiddenCount = { hidden: 0, exact: true, unchecked: 0, at: 0 };
      let stoppedEarly = false;
      // The list may be missing runs (index still building, or rows changed under the page faster than the retries).
      let incomplete = false;
      let runIndexInfo: { state: string; behind: boolean } | undefined;
      const runIndex = opts.runIndex;
      if (!includeUnverified && runIndex !== undefined && states.length === 1 && INDEXED_LISTS.has(states[0]!)) {
        // From the run index: only the first few hinted rows are read, each checked
        // against its hint; the proof (viewPage) decides what is shown about each.
        const state = states[0] as 'pending_approval' | 'outcome_unknown';
        const sort = sortRaw as QueueSort;
        timing = { freshenMs: 0, sortMs: 0, fetchMs: 0, countMs: 0, proofMs: 0, totalMs: 0 };
        const tFreshen = performance.now();
        await runIndex.freshen(); // this instance's own committed changes
        timing.freshenMs = performance.now() - tFreshen;
        const status = runIndex.status();
        const firstBuild = runIndex.firstBuild;
        runIndexInfo = { state: status.state, behind: status.behind };
        const after: QueueKey | null = cursor ? { t: await cursorUs(pool, cursor.created_at), id: cursor.id.toLowerCase() } : null;
        type IndexedRow = RunRow & QueueRow;
        const ip = await indexedPage<IndexedRow>(pool, runIndex, state, sort, after, limitNum, selectCols,
          opts.queueRetries ?? QUEUE_RETRIES, timing);
        const cursorOf = (r: IndexedRow) => encodeCursor(sort === 'updated_at_desc' ? r.updated_at_pg : r.created_at_pg, r.id);
        const keyOf = (r: IndexedRow): QueueKey | null => {
          const t = sort === 'created_at_asc' ? r.created_us : r.updated_us;
          return t === null ? null : { t: Number(t), id: r.id };
        };
        if (!firstBuild) {
          page = ip.rows;
          incomplete = ip.incomplete;
          const lastRow = ip.rows[ip.rows.length - 1];
          nextCursor = !ip.more ? null
            : lastRow ? cursorOf(lastRow)
            : (cursorRaw ?? startCursor(sort)); // incomplete and empty: never null
        } else {
          // The first build isn't done: the ids found so far plus the walk, as before
          // the index; the list may be incomplete. Shown only up to where the walk got,
          // so next_cursor never skips a row it hasn't checked.
          incomplete = true;
          const w = await walkPage(pool, auditKeys, states, sortRaw, cursor, limitNum);
          stoppedEarly = w.stoppedEarly;
          const have = new Set(ip.rows.map(r => r.id));
          const extra = w.picked.filter(r => !have.has(r.id)).map(r => r.id);
          const { rows: walkedRows } = extra.length === 0 ? { rows: [] as IndexedRow[] } : await pool.query<IndexedRow>(
            `SELECT ${selectCols}, ${QUEUE_HINT_COLUMNS} FROM action_runs ar WHERE ar.id = ANY($1::uuid[])`, [extra]);
          const frontier: QueueKey | null | undefined = w.reachedEnd ? undefined
            : w.last && w.last.us !== null ? { t: Number(w.last.us), id: w.last.id } : after;
          const merged = [...ip.rows, ...walkedRows]
            .filter(r => r.current_state === state)
            .map(r => ({ r, k: keyOf(r) }))
            .filter((x): x is { r: IndexedRow; k: QueueKey } => x.k !== null
              && (after === null || keyCompare(x.k, after, sort) > 0)
              && (frontier === undefined || (frontier !== null && keyCompare(x.k, frontier, sort) <= 0)))
            .sort((a, b) => keyCompare(a.k, b.k, sort));
          const shown = merged.slice(0, limitNum).map(x => x.r);
          page = shown;
          const lastRow = shown[shown.length - 1];
          if (merged.length > limitNum) nextCursor = cursorOf(lastRow!);
          else if (!w.reachedEnd) nextCursor = w.last ? encodeCursor(w.last.k, w.last.id) : (cursorRaw ?? startCursor(sort));
          else if (ip.more && lastRow) nextCursor = cursorOf(lastRow);
          else nextCursor = null;
        }
        // Hidden and unchecked rows, for one moment (src/runIndex/hidden.ts). Whether the
        // page is complete says nothing about them: that is `incomplete`.
        const tCount = performance.now();
        const answer = await hiddenCacheOf(runIndex).get(state, () => computeHidden(pool, runIndex, state, {
          keys: auditKeys, capOverHinted: HIDDEN_COUNT_CAP_OVER_HINTED,
        }));
        timing.countMs = performance.now() - tCount;
        hidden = { hidden: answer.hidden, exact: answer.exact, unchecked: answer.unchecked, at: performance.now() };
        if (answer.rewound && runIndexInfo.state === 'ready') {
          // A restored database: the follower will find it out too; say so now, and have it look.
          runIndexInfo = { state: 'rebuilding', behind: true };
          void runIndex.catchUp(0).catch(() => undefined);
        }
      } else if (includeUnverified) {
        // Every row, as stored; the ones the audit log doesn't prove are marked verified: false.
        // One index range per state, merged, as walkChunk does.
        const col = sortRaw === 'updated_at_desc' ? 'updated_at' : 'created_at';
        const [dir, op] = sortRaw === 'updated_at_desc' ? ['DESC', '<'] : ['ASC', '>'];
        const params: unknown[] = cursor ? [cursor.created_at, cursor.id] : [];
        const after = cursor ? `AND (ar.${col}, ar.id) ${op} ($1::timestamptz, $2::uuid)` : '';
        const branches = states.map(st => {
          params.push(st);
          return `(SELECT ${selectCols} FROM action_runs ar WHERE ar.current_state = $${params.length} ${after}
                    ORDER BY ar.${col} ${dir}, ar.id ${dir} LIMIT ${limitNum + 1})`;
        });
        const { rows } = await orderedScan<RunRow>(pool,
          `SELECT * FROM (${branches.join(' UNION ALL ')}) w ORDER BY ${col} ${dir}, id ${dir} LIMIT ${limitNum + 1}`, params);
        const hasMore = rows.length > limitNum;
        page = hasMore ? rows.slice(0, limitNum) : rows;
        const lastRow = page[page.length - 1];
        nextCursor = hasMore && lastRow
          ? encodeCursor(sortRaw === 'updated_at_desc' ? lastRow.updated_at_pg : lastRow.created_at_pg, lastRow.id)
          : null;
      } else {
        // Walk the list in order (ids and sort keys), keeping rows with a verified proposal.
        const w = await walkPage(pool, auditKeys, states, sortRaw, cursor, limitNum);
        const { picked, last } = w;
        stoppedEarly = w.stoppedEarly;
        const shown = picked.slice(0, limitNum);
        if (picked.length > limitNum) nextCursor = encodeCursor(shown[shown.length - 1]!.k, shown[shown.length - 1]!.id);
        else if (stoppedEarly) nextCursor = last ? encodeCursor(last.k, last.id) : (cursorRaw ?? null);
        else nextCursor = null;
        const { rows } = shown.length === 0 ? { rows: [] as RunRow[] } : await pool.query<RunRow>(
          `SELECT ${selectCols} FROM action_runs ar WHERE ar.id = ANY($1::uuid[])`, [shown.map(r => r.id)]);
        const byId = new Map(rows.map(r => [r.id, r]));
        page = shown.flatMap(r => byId.get(r.id) ?? []);
        if (cursor === null && w.reachedEnd && !stoppedEarly) {
          // This walk saw the whole list, every row known: its count is exact (no second walk).
          hidden = { hidden: w.junkSeen, exact: true, unchecked: 0, at: performance.now() };
          hiddenCounts.set(countKey(states), hidden);
        } else {
          hidden = await hiddenCount(pool, auditKeys, states, w.budgetLeft);
        }
      }

      const tProof = performance.now();
      const views = await viewPage(pool, auditKeys, catalog, page);
      if (timing) {
        timing.proofMs = performance.now() - tProof;
        timing.totalMs = performance.now() - tRequest;
        opts.onQueueTiming?.(timing);
      }
      res.status(200).json({
        runs: page.map(r => {
          const v = views.get(r.id);
          const view = v?.view.ok ? v.view.value : null;
          const prop = view?.proposal;
          const quorum = prop?.quorumThreshold ?? Number(r.quorum_threshold);
          const decision = view?.decision ?? null;
          // When the approve/reject outcome was recorded (any rejection counts here).
          const decidedEvent = view ? (view.approved ?? view.rejected) : null;
          return {
            id:               r.id,
            correlation_id:   r.correlation_id,
            tool_name:        prop?.toolName ?? r.tool_name,
            actor_id:         prop?.actorId ?? r.actor_id,
            current_state:    view?.state ?? r.current_state,
            risk_tier:        prop?.riskTier ?? r.risk_tier,
            ttl_expires_at:   prop ? prop.ttlExpiresAt : r.ttl_expires_at,
            created_at:       r.created_at,
            updated_at:       r.updated_at,
            approved_by:      view ? (view.approved?.actorId ?? null) : null,
            // The binding hash (sha256 of the canonical tool, catalog version and
            // payload). Approver-only like the whole route; the UI checks a
            // receipt's binding_hash against it.
            payload_hash:     prop?.payloadHash ?? r.payload_hash,
            quorum_threshold: quorum,
            ...(quorum > 1 ? { votes_so_far: view?.votes.length ?? 0 } : {}),
            // From the verified proposed event's redacted payload (never the encrypted one).
            target:           v?.target ?? null,
            // Who made the human decision: the approver, or the rejecting approver
            // (REJECTED_BY_APPROVER only: a PAYLOAD_HASH_MISMATCH rejection is the gateway refusing
            // someone's approval, not their rejection). From verified events only.
            decided_by:       decision?.actorId ?? null,
            decided_at:       decidedEvent ? decidedEvent.createdAt : null,
            // false: the audit log doesn't prove this run, or its row says something else.
            // Deciding it is refused (AUDIT_PROOF_FAILED); the UI says it can't be verified.
            verified:         view !== null && view.mismatches.length === 0,
          };
        }),
        next_cursor: nextCursor,
        // Rows in these states the gateway never wrote (no verified proposed event): hidden
        // unless include_unverified=true. exact: false means "at least this many".
        unverified_hidden: hidden.hidden,
        unverified_hidden_exact: hidden.exact,
        // Rows in these states not yet told apart (among those counted): neither hidden nor
        // shown as genuine. Above 0, the list may be missing runs.
        unverified_unchecked: hidden.unchecked,
        // The page stopped before it was full (RUNS_CHECK_BUDGET): next_cursor continues it.
        scan_stopped_early: stoppedEarly,
        // The list may be missing runs: the run index is still being built, or rows
        // changed under the page faster than it could re-read them. next_cursor is then
        // never null (load more / poll again).
        incomplete,
        // Lists served from the run index: its state, and whether it is behind the audit log.
        ...(runIndexInfo ? { run_index: runIndexInfo } : {}),
      });
    } catch (err) { next(err); }
  });

  return router;
}
