import express from 'express';
import type { Pool } from 'pg';
import { requireRole } from '../auth/middleware';
import { breakerBlocksSql, breakerIgnoredSql } from '../connectors/breakerRule';
import { AUDIT_EVENT_TYPES, isoOrNull } from '../audit/chain';
import { nestsWithin } from '../audit/jsonbSafe';
import { groupByBudget, readCost, toLoc } from '../audit/eventReads';
import { withinBudget } from '../db/byteBudget';
import { AUDIT_EVENT_MAX_BYTES, eventColumns } from '../db/sizeLimits';

/** Deeper stored jsonb is left out of /audit responses (the gateway writes at most 20 levels). */
const AUDIT_JSON_MAX_DEPTH = 64;

// Correlation ids are randomUUID() values. Fixed-length pattern, no unbounded quantifiers.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// ---------------------------------------------------------------------------
// Cursor helpers
// ---------------------------------------------------------------------------

type AuditOrder = 'asc' | 'desc';

// asc cursors keep their original shape ({ seq_no }) so cursors already held by
// clients stay valid. desc cursors carry dir: 'desc' so a cursor can't be
// replayed in the other direction (which would silently skip or repeat rows).
interface AuditCursor { seq_no: number; dir: AuditOrder }

function decodeCursor(raw: string): AuditCursor | null {
  try {
    const json = Buffer.from(raw, 'base64url').toString('utf8');
    const parsed = JSON.parse(json) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    const p = parsed as Record<string, unknown>;
    if (typeof p['seq_no'] !== 'number') return null;
    if (!Number.isInteger(p['seq_no'] as number) || (p['seq_no'] as number) < 0) return null;
    const dir = p['dir'];
    if (dir !== undefined && dir !== 'desc') return null;
    return { seq_no: p['seq_no'] as number, dir: dir === 'desc' ? 'desc' : 'asc' };
  } catch {
    return null;
  }
}

function encodeCursor(seq_no: number, dir: AuditOrder): string {
  const body = dir === 'desc' ? { seq_no, dir } : { seq_no };
  return Buffer.from(JSON.stringify(body)).toString('base64url');
}

// Two fixed query texts (chosen by order, never built from input) so each
// direction keeps a plain range condition on seq_no.
const AUDIT_FILTERS_SQL = `
           AND ($2::varchar IS NULL OR tool_name = $2)
           AND ($3::varchar IS NULL OR actor_id = $3)
           AND ($4::varchar IS NULL OR event_type = $4)
           -- Unknown correlation_id: the subquery yields NULL, "= NULL" matches
           -- nothing, so the result is empty (never the unfiltered log). A run
           -- removed by retention also returns empty here.
           AND ($6::varchar IS NULL OR action_run_id =
                (SELECT id FROM action_runs WHERE correlation_id = $6))`;

// Step 1 locates the page (seq_no and size only); step 2 loads it in bounded queries
// (src/audit/eventReads.ts). An event over the size limit (migration 032) is listed
// without its contents (oversized: true).
const AUDIT_SELECT_SQL = `SELECT seq_no, byte_size
         FROM audit_events`;

/** A page stops before this many bytes of events (at least one event per page). */
export const AUDIT_PAGE_BUDGET_BYTES = 8 * 1024 * 1024;

const AUDIT_QUERY: Record<AuditOrder, string> = {
  // $1 = last seq_no seen (0 = from the start)
  asc: `${AUDIT_SELECT_SQL}
         WHERE seq_no > $1${AUDIT_FILTERS_SQL}
         ORDER BY seq_no ASC
         LIMIT $5`,
  // $1 = last seq_no seen (NULL = from the newest)
  desc: `${AUDIT_SELECT_SQL}
         WHERE ($1::bigint IS NULL OR seq_no < $1)${AUDIT_FILTERS_SQL}
         ORDER BY seq_no DESC
         LIMIT $5`,
};

// ---------------------------------------------------------------------------
// GET /audit — paginated, filterable audit event list
// ---------------------------------------------------------------------------

export function auditRouter(pool: Pool): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const q = req.query as Record<string, string | undefined>;
      const toolName  = q['tool_name'];
      const actorId   = q['actor_id'];
      const eventType = q['event_type'];
      const correlationId = q['correlation_id'];
      const limitRaw  = q['limit'];
      const cursorRaw = q['cursor'];
      const orderRaw  = q['order'];

      const limitNum = limitRaw !== undefined ? parseInt(limitRaw, 10) : 50;
      if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 200) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'limit',
          detail: 'must be an integer between 1 and 200',
        });
        return;
      }

      if (eventType !== undefined && !(AUDIT_EVENT_TYPES as readonly string[]).includes(eventType)) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'event_type',
          detail: `must be one of: ${[...AUDIT_EVENT_TYPES].join(', ')}`,
        });
        return;
      }

      if (correlationId !== undefined && (typeof correlationId !== 'string' || !UUID_RE.test(correlationId))) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'correlation_id',
          detail: 'must be a UUID',
        });
        return;
      }

      if (orderRaw !== undefined && orderRaw !== 'asc' && orderRaw !== 'desc') {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'order',
          detail: 'must be asc or desc',
        });
        return;
      }
      const order: AuditOrder = orderRaw === 'desc' ? 'desc' : 'asc';

      let cursor: AuditCursor | null = null;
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

      if (cursor !== null && cursor.dir !== order) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'cursor',
          detail: `cursor was issued for order=${cursor.dir}`,
        });
        return;
      }

      const cursorSeqNo = order === 'asc' ? (cursor?.seq_no ?? 0) : (cursor?.seq_no ?? null);

      const { rows: found } = await pool.query<{ seq_no: string; byte_size: string | null }>(
        AUDIT_QUERY[order],
        [cursorSeqNo, toolName ?? null, actorId ?? null, eventType ?? null, limitNum + 1,
         correlationId ?? null],
      );
      // The page: up to limitNum events, and up to AUDIT_PAGE_BUDGET_BYTES of them.
      const want = groupByBudget(found.slice(0, limitNum).map(toLoc), AUDIT_PAGE_BUDGET_BYTES)[0] ?? [];
      const hasMore = found.length > want.length;
      type AuditRow = {
        seq_no: string; action_run_id: string; event_type: string;
        actor_id: string; tool_name: string; payload_redacted: unknown;
        metadata: unknown; created_at: Date; event_hash: string; prev_event_hash: string; byte_size: string | null;
      };
      // A stored value too deep to serialize is left out (flagged), never a failed page.
      // Times JavaScript can't represent serialize as null.
      const within = (v: unknown) => nestsWithin(v, AUDIT_JSON_MAX_DEPTH);
      const bodyOf = (page: AuditRow[]): Buffer => Buffer.from(JSON.stringify({
        events: page.map(r => ({
          seq_no:          Number(r.seq_no),
          action_run_id:   r.action_run_id,
          event_type:      r.event_type,
          actor_id:        r.actor_id,
          tool_name:       r.tool_name,
          payload_redacted: within(r.payload_redacted) ? r.payload_redacted ?? null : null,
          metadata:        within(r.metadata) ? r.metadata ?? null : null,
          ...(within(r.payload_redacted) ? {} : { payload_redacted_omitted: true }),
          ...(within(r.metadata) ? {} : { metadata_omitted: true }),
          ...(Number(r.byte_size) > AUDIT_EVENT_MAX_BYTES ? { oversized: true } : {}),
          created_at:      isoOrNull(r.created_at),
          // Chain links (HMAC outputs; the key stays outside the DB).
          event_hash:      r.event_hash,
          prev_event_hash: r.prev_event_hash,
        })),
        next_cursor: hasMore ? encodeCursor(Number(page[page.length - 1]!.seq_no), order) : null,
      }));
      // Loaded, and turned into the response, within the byte budget (src/db/byteBudget.ts).
      const body = want.length === 0 ? bodyOf([]) : await withinBudget(pool, want.reduce((n, l) => n + readCost(l.size), 0),
        async c => (await c.query<AuditRow>(
          `SELECT ${eventColumns()} FROM public.audit_events WHERE seq_no = ANY($1::bigint[]) ORDER BY seq_no ${order === 'asc' ? 'ASC' : 'DESC'}`,
          [want.map(l => l.seqText)])).rows,
        bodyOf);
      res.status(200).type('application/json').send(body);
    } catch (err) { next(err); }
  });

  // -------------------------------------------------------------------------
  // GET /audit/chain-status — lightweight head consistency check (not a full
  // chain walk; use the verify-chain CLI for full integrity verification).
  //
  // Passes only when all of these hold:
  //   1. the head points at an event row that exists (or, at seq 0, no events exist);
  //   2. that event's event_hash equals the head's event_hash;
  //   3. no event has a seq_no greater than the head's (the head is the newest event).
  // Head, head event and newest seq_no are read in ONE statement, so they come
  // from one snapshot. The writer inserts an event and moves the head in the
  // same transaction, so a concurrent append is seen in full or not at all and
  // can't produce a false failure.
  // -------------------------------------------------------------------------

  router.get('/chain-status', requireRole('approver'), async (_req, res, next): Promise<void> => {
    try {
      const { rows } = await pool.query<{
        head_seq_no: string | null; head_event_hash: string | null;
        ev_event_hash: string | null; ev_event_type: string | null; ev_created_at: Date | null;
        newest_seq_no: string | null; now: Date;
      }>(
        `SELECT h.seq_no      AS head_seq_no,
                h.event_hash  AS head_event_hash,
                ev.event_hash AS ev_event_hash,
                ev.event_type AS ev_event_type,
                ev.created_at AS ev_created_at,
                (SELECT max(seq_no) FROM audit_events) AS newest_seq_no,
                clock_timestamp() AS now
           FROM (SELECT 1) AS one
           LEFT JOIN audit_chain_head h ON h.id = 1
           LEFT JOIN audit_events ev ON ev.seq_no = h.seq_no`,
      );
      const r = rows[0]!;

      if (r.head_seq_no === null || r.head_event_hash === null) {
        res.status(503).json({ error: 'CHAIN_HEAD_MISSING' });
        return;
      }

      const headSeqNo   = Number(r.head_seq_no);
      const newestSeqNo = r.newest_seq_no === null ? 0 : Number(r.newest_seq_no);

      // The first condition (numbered above) that fails; null when all pass.
      // These name checks, not run outcomes, so they aren't ReasonCodes.
      let failedCheck: 'head_event_exists' | 'head_hash_matches' | 'head_is_newest' | null = null;
      if (headSeqNo > 0 && r.ev_event_hash === null) failedCheck = 'head_event_exists';
      else if (headSeqNo > 0 && r.ev_event_hash !== r.head_event_hash) failedCheck = 'head_hash_matches';
      else if (newestSeqNo > headSeqNo) failedCheck = 'head_is_newest';

      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json({
        head_seq_no:               headSeqNo,
        head_event_hash:           r.head_event_hash,
        head_event_type:           r.ev_event_type,
        head_created_at:           r.ev_created_at === null ? null : isoOrNull(r.ev_created_at),
        newest_seq_no:             newestSeqNo,
        head_matches_events_table: failedCheck === null,
        failed_check:              failedCheck,
        checked_at:                r.now,
        note: 'lightweight check only — run verify-chain CLI for full integrity verification',
      });
    } catch (err) { next(err); }
  });

  return router;
}

// ---------------------------------------------------------------------------
// GET /circuit-breakers — current breaker state per tool
// ---------------------------------------------------------------------------

/**
 * The breaker rows of the catalog's tools only: the database login can insert
 * rows under any tool name, and those don't block anything the gateway runs,
 * so they are not listed (the answer stays as small as the catalog).
 *
 * `tripped` is the rule the policy and the executor apply (connectors/breakerRule.ts),
 * not the row's flag: true only while the trip blocks calls. `trip_ignored`: the
 * row is marked tripped but the gateway ignores it (no reset time, or one
 * further ahead than CIRCUIT_BREAKER_RESET_SECONDS), so it blocks nothing.
 */
export function circuitBreakersRouter(pool: Pool, toolNames: () => string[], resetSecs: number): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), async (_req, res, next): Promise<void> => {
    try {
      const { rows } = await pool.query<{
        tool_name: string; error_count: number; last_error_at: Date | null;
        blocks: boolean; ignored: boolean; tripped_at: Date | null; reset_at: Date | null;
      }>(
        `SELECT tool_name, error_count, last_error_at, tripped_at, reset_at,
                ${breakerBlocksSql('circuit_breaker', 'clock_timestamp()', '$2')} AS blocks,
                ${breakerIgnoredSql('circuit_breaker', 'clock_timestamp()', '$2')} AS ignored
         FROM circuit_breaker
         WHERE tool_name = ANY($1::text[])
         ORDER BY tool_name`,
        [toolNames(), resetSecs],
      );

      res.status(200).json({
        circuit_breakers: rows.map(r => ({
          tool_name:    r.tool_name,
          error_count:  r.error_count,
          last_error_at: r.last_error_at ?? null,
          tripped:      r.blocks,
          trip_ignored: r.ignored,
          tripped_at:   r.tripped_at ?? null,
          reset_at:     r.reset_at ?? null,
        })),
      });
    } catch (err) { next(err); }
  });

  return router;
}
