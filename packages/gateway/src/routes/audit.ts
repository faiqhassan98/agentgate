import express from 'express';
import type { Pool } from 'pg';
import { requireRole } from '../auth/middleware';
import { AUDIT_EVENT_TYPES } from '../audit/chain';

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

const AUDIT_SELECT_SQL = `SELECT seq_no, action_run_id, event_type, actor_id, tool_name,
                payload_redacted, metadata, created_at, event_hash, prev_event_hash
         FROM audit_events`;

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

      const { rows } = await pool.query<{
        seq_no: string; action_run_id: string; event_type: string;
        actor_id: string; tool_name: string; payload_redacted: unknown;
        metadata: unknown; created_at: Date; event_hash: string; prev_event_hash: string;
      }>(
        AUDIT_QUERY[order],
        [cursorSeqNo, toolName ?? null, actorId ?? null, eventType ?? null, limitNum + 1,
         correlationId ?? null],
      );

      const hasMore = rows.length > limitNum;
      const page    = hasMore ? rows.slice(0, limitNum) : rows;
      const nextCursor = hasMore
        ? encodeCursor(Number(page[page.length - 1]!.seq_no), order)
        : null;

      res.status(200).json({
        events: page.map(r => ({
          seq_no:          Number(r.seq_no),
          action_run_id:   r.action_run_id,
          event_type:      r.event_type,
          actor_id:        r.actor_id,
          tool_name:       r.tool_name,
          payload_redacted: r.payload_redacted ?? null,
          metadata:        r.metadata ?? null,
          created_at:      r.created_at,
          // Chain links (HMAC outputs; the key stays outside the DB).
          event_hash:      r.event_hash,
          prev_event_hash: r.prev_event_hash,
        })),
        next_cursor: nextCursor,
      });
    } catch (err) { next(err); }
  });

  // -------------------------------------------------------------------------
  // GET /audit/chain-status — lightweight head consistency check (not a full
  // chain walk; use the verify-chain CLI for full integrity verification)
  // -------------------------------------------------------------------------

  router.get('/chain-status', requireRole('approver'), async (_req, res, next): Promise<void> => {
    try {
      const { rows: headRows } = await pool.query<{
        seq_no: string; event_hash: string;
      }>('SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1');

      if (!headRows[0]) {
        res.status(503).json({ error: 'CHAIN_HEAD_MISSING' });
        return;
      }

      const headSeqNo    = Number(headRows[0].seq_no);
      const headEventHash = headRows[0].event_hash;

      res.setHeader('Cache-Control', 'no-store');

      // Genesis state: no events written yet — head is valid by definition.
      if (headSeqNo === 0) {
        const { rows: nowRows } = await pool.query<{ now: Date }>(
          'SELECT clock_timestamp() AS now',
        );
        res.status(200).json({
          head_seq_no:              0,
          head_event_hash:          headEventHash,
          head_event_type:          null,
          head_created_at:          null,
          head_matches_events_table: true,
          checked_at:               nowRows[0]!.now,
          note: 'lightweight check only — run verify-chain CLI for full integrity verification',
        });
        return;
      }

      const { rows: evRows } = await pool.query<{
        event_hash: string; event_type: string; created_at: Date; now: Date;
      }>(
        `SELECT event_hash, event_type, created_at, clock_timestamp() AS now
         FROM audit_events WHERE seq_no = $1`,
        [headSeqNo],
      );

      if (!evRows[0]) {
        // Head seq_no has no matching event row — this is a tamper signal.
        const { rows: nowRows } = await pool.query<{ now: Date }>(
          'SELECT clock_timestamp() AS now',
        );
        res.status(200).json({
          head_seq_no:              headSeqNo,
          head_event_hash:          headEventHash,
          head_event_type:          null,
          head_created_at:          null,
          head_matches_events_table: false,
          checked_at:               nowRows[0]!.now,
          note: 'lightweight check only — run verify-chain CLI for full integrity verification',
        });
        return;
      }

      const ev = evRows[0];
      res.status(200).json({
        head_seq_no:              headSeqNo,
        head_event_hash:          headEventHash,
        head_event_type:          ev.event_type,
        head_created_at:          ev.created_at,
        head_matches_events_table: ev.event_hash === headEventHash,
        checked_at:               ev.now,
        note: 'lightweight check only — run verify-chain CLI for full integrity verification',
      });
    } catch (err) { next(err); }
  });

  return router;
}

// ---------------------------------------------------------------------------
// GET /circuit-breakers — current breaker state per tool
// ---------------------------------------------------------------------------

export function circuitBreakersRouter(pool: Pool): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), async (_req, res, next): Promise<void> => {
    try {
      const { rows } = await pool.query<{
        tool_name: string; error_count: number; last_error_at: Date | null;
        tripped: boolean; tripped_at: Date | null; reset_at: Date | null;
      }>(
        `SELECT tool_name, error_count, last_error_at, tripped, tripped_at, reset_at
         FROM circuit_breaker
         ORDER BY tool_name`,
      );

      res.status(200).json({
        circuit_breakers: rows.map(r => ({
          tool_name:    r.tool_name,
          error_count:  r.error_count,
          last_error_at: r.last_error_at ?? null,
          tripped:      r.tripped,
          tripped_at:   r.tripped_at ?? null,
          reset_at:     r.reset_at ?? null,
        })),
      });
    } catch (err) { next(err); }
  });

  return router;
}
