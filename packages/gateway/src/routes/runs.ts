import { performance } from 'node:perf_hooks';
import express from 'express';
import type { Pool } from 'pg';
import { requireRole } from '../auth/middleware';
import type { ToolCatalog } from '../tools/registry';
import { resolveTarget } from '../tools/target';
import type { KeyRing } from '../config';
import { chainedEventFromRow, type ChainedEvent } from '../audit/chain';
import {
  attempt, ChainProof, loadBindingCutoff, PROOF_EVENT_TYPES, reportRowMismatch, reportUnproven, viewRun, VIEW_ROW_COLUMNS,
  type EventRow, type Proof, type RunView, type ViewRow,
} from '../audit/proof';
import { checkProposals, WALK_MAX } from '../audit/proposals';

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

/** A page's runs as their verified audit events describe them (one query for all events). */
async function viewPage(pool: Pool, keys: KeyRing<string>, rows: ViewRow[]): Promise<Map<string, Proof<RunView>>> {
  const out = new Map<string, Proof<RunView>>();
  if (rows.length === 0) return out;
  const [cutoff, { rows: evRows }] = await Promise.all([
    loadBindingCutoff(pool),
    // Only the event types a proof reads (a run can have any number of detail_viewed events).
    pool.query<EventRow>('SELECT * FROM audit_events WHERE action_run_id = ANY($1::uuid[]) AND event_type = ANY($2::text[]) ORDER BY seq_no',
      [rows.map(r => r.id), PROOF_EVENT_TYPES]),
  ]);
  const byRun = new Map<string, ChainedEvent[]>();
  for (const r of evRows) {
    const e = chainedEventFromRow(r);
    const list = byRun.get(e.actionRunId ?? '');
    if (list) list.push(e); else byRun.set(e.actionRunId ?? '', [e]);
  }
  for (const row of rows) {
    const chain = new ChainProof(pool, keys, { step: 'runs_list', runId: row.id });
    const v = await attempt(async () => viewRun(chain, row, byRun.get(row.id) ?? [], cutoff));
    if (!v.ok) reportUnproven('runs_list', row, v.check, v.detail);
    else reportRowMismatch('runs_list', row, v.value.mismatches);
    out.set(row.id, v);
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

interface Walked { id: string; correlation_id: string; k: string }
interface HiddenCount { hidden: number; exact: boolean; at: number }
const hiddenCounts = new Map<string, HiddenCount>();
/** Counts being computed, shared by concurrent requests for the same states. */
const hiddenCountsInFlight = new Map<string, Promise<HiddenCount>>();
/** Test-only. */
export function resetHiddenCounts_TEST_ONLY(): void { hiddenCounts.clear(); hiddenCountsInFlight.clear(); }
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
  const { rows } = await pool.query<Walked>(
    `SELECT id, correlation_id, k FROM (${branches.join(' UNION ALL ')}) w ORDER BY ts ${dir}, id ${dir} LIMIT ${n}`, params);
  return rows;
}

/** How many rows in `states` have no verified proposal (kept HIDDEN_COUNT_TTL_MS). */
async function hiddenCount(pool: Pool, keys: KeyRing<string>, states: string[], budget: number): Promise<HiddenCount> {
  const key = countKey(states);
  const known = hiddenCounts.get(key);
  if (known && performance.now() - known.at < HIDDEN_COUNT_TTL_MS) return known;
  const running = hiddenCountsInFlight.get(key);
  if (running) return running;
  const p = countHidden(pool, keys, states, budget, key).finally(() => hiddenCountsInFlight.delete(key));
  hiddenCountsInFlight.set(key, p);
  return p;
}

async function countHidden(pool: Pool, keys: KeyRing<string>, states: string[], budget: number, key: string): Promise<HiddenCount> {
  const { rows: idRows } = await pool.query<{ id: string }>(
    `SELECT id FROM action_runs WHERE current_state = ANY($1::text[]) LIMIT ${WALK_MAX + 1}`, [states]);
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
  const out = { hidden, exact: unknown === 0 && rows.length <= WALK_MAX, at: performance.now() };
  hiddenCounts.set(key, out);
  return out;
}

export function runsRouter(pool: Pool, catalog: ToolCatalog, auditKeys: KeyRing<string>): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const q = req.query as Record<string, string | undefined>;
      const stateRaw  = q['state']  ?? 'pending_approval';
      const limitRaw  = q['limit'];
      const cursorRaw = q['cursor'];
      const sortRaw   = q['sort']   ?? 'created_at_asc';

      // Parse comma-separated state values
      const states = stateRaw.includes(',')
        ? stateRaw.split(',').map(s => s.trim()).filter(s => s.length > 0)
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

      const orderClause = sortRaw === 'updated_at_desc'
        ? 'ORDER BY ar.updated_at DESC, ar.id DESC'
        : 'ORDER BY ar.created_at ASC, ar.id ASC';

      // The row is only the index (the state filter and the order). What the list shows
      // about a run comes from its verified audit events (viewPage); a run they don't
      // prove, or whose row disagrees with them, is marked verified: false.
      const selectCols = `${VIEW_ROW_COLUMNS.split(', ').map(c => `ar.${c}`).join(', ')},
                  ar.created_at, ar.updated_at,
                  ar.created_at::text AS created_at_pg, ar.updated_at::text AS updated_at_pg`;

      let page: RunRow[];
      let nextCursor: string | null;
      let hidden: HiddenCount = { hidden: 0, exact: true, at: 0 };
      let stoppedEarly = false;
      if (includeUnverified) {
        // Every row, as stored; the ones the audit log doesn't prove are marked verified: false.
        let rows: RunRow[];
        if (cursor === null) {
          ({ rows } = await pool.query<RunRow>(
            `SELECT ${selectCols}
             FROM action_runs ar
             WHERE ar.current_state = ANY($1::text[])
             ${orderClause}
             LIMIT $2`,
            [states, limitNum + 1],
          ));
        } else {
          const cursorCol = sortRaw === 'updated_at_desc' ? 'ar.updated_at' : 'ar.created_at';
          const cursorOp  = sortRaw === 'updated_at_desc' ? '<' : '>';
          ({ rows } = await pool.query<RunRow>(
            `SELECT ${selectCols}
             FROM action_runs ar
             WHERE ar.current_state = ANY($1::text[])
               AND (${cursorCol}, ar.id) ${cursorOp} ($2::timestamptz, $3::uuid)
             ${orderClause}
             LIMIT $4`,
            [states, cursor.created_at, cursor.id, limitNum + 1],
          ));
        }
        const hasMore = rows.length > limitNum;
        page = hasMore ? rows.slice(0, limitNum) : rows;
        const lastRow = page[page.length - 1];
        nextCursor = hasMore && lastRow
          ? encodeCursor(sortRaw === 'updated_at_desc' ? lastRow.updated_at_pg : lastRow.created_at_pg, lastRow.id)
          : null;
      } else {
        // Walk the list in order (ids and sort keys), keeping rows with a verified proposal.
        let budget = RUNS_CHECK_BUDGET;
        const picked: Walked[] = [];
        let last: Walked | null = null;
        let at = cursor;
        let size = PAGE_WALK_CHUNK;
        let junkSeen = 0;
        let reachedEnd = false;
        for (;;) {
          const chunk = await walkChunk(pool, states, sortRaw, at, size);
          if (chunk.length === 0) { reachedEnd = true; break; }
          const { verdict, checked } = await checkProposals(pool, auditKeys, chunk, { site: 'runs_list', budget });
          budget -= checked;
          let i = 0;
          for (; i < chunk.length; i++) {
            const r = chunk[i]!;
            const v = verdict.get(r.id);
            if (v === undefined) { stoppedEarly = true; break; }
            last = r;
            if (v) picked.push(r); else junkSeen++;
            if (picked.length > limitNum) break;
          }
          if (stoppedEarly || picked.length > limitNum) break;
          if (chunk.length < size) { reachedEnd = true; break; }
          at = { created_at: chunk[chunk.length - 1]!.k, id: chunk[chunk.length - 1]!.id };
          size = Math.min(size * 4, PAGE_WALK_CHUNK_MAX);
        }
        const shown = picked.slice(0, limitNum);
        if (picked.length > limitNum) nextCursor = encodeCursor(shown[shown.length - 1]!.k, shown[shown.length - 1]!.id);
        else if (stoppedEarly) nextCursor = last ? encodeCursor(last.k, last.id) : (cursorRaw ?? null);
        else nextCursor = null;
        const { rows } = shown.length === 0 ? { rows: [] as RunRow[] } : await pool.query<RunRow>(
          `SELECT ${selectCols} FROM action_runs ar WHERE ar.id = ANY($1::uuid[])`, [shown.map(r => r.id)]);
        const byId = new Map(rows.map(r => [r.id, r]));
        page = shown.flatMap(r => byId.get(r.id) ?? []);
        if (cursor === null && reachedEnd && !stoppedEarly) {
          // This walk saw the whole list, every row known: its count is exact (no second walk).
          hidden = { hidden: junkSeen, exact: true, at: performance.now() };
          hiddenCounts.set(countKey(states), hidden);
        } else {
          hidden = await hiddenCount(pool, auditKeys, states, Math.max(budget, 0));
        }
      }

      const views = await viewPage(pool, auditKeys, page);
      res.status(200).json({
        runs: page.map(r => {
          const v = views.get(r.id);
          const view = v?.ok ? v.value : null;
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
            target:           prop ? resolveTarget(catalog.lookup(prop.toolName), prop.event.payloadRedacted) : null,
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
        // The page stopped before it was full (RUNS_CHECK_BUDGET): next_cursor continues it.
        scan_stopped_early: stoppedEarly,
      });
    } catch (err) { next(err); }
  });

  return router;
}
