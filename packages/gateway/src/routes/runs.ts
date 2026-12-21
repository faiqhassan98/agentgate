import express from 'express';
import type { Pool } from 'pg';
import { requireRole } from '../auth/middleware';

const VALID_STATES = new Set([
  'proposed', 'pending_approval', 'approved', 'executing',
  'executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown',
]);

const CURSOR_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

export function runsRouter(pool: Pool): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const q = req.query as Record<string, string | undefined>;
      const state    = q['state']  ?? 'pending_approval';
      const limitRaw = q['limit'];
      const cursorRaw = q['cursor'];

      if (!VALID_STATES.has(state)) {
        res.status(400).json({
          error: 'INVALID_FIELD',
          field: 'state',
          detail: `must be one of: ${[...VALID_STATES].join(', ')}`,
        });
        return;
      }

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

      type RunRow = {
        id: string; correlation_id: string; tool_name: string; actor_id: string;
        current_state: string; risk_tier: number;
        ttl_expires_at: Date | null; created_at: Date;
        created_at_pg: string; // raw PG text with µs precision, used for the cursor
        quorum_threshold: number;
        votes_so_far: string; // COUNT(*) comes back as string from pg
      };

      let rows: RunRow[];
      if (cursor === null) {
        ({ rows } = await pool.query<RunRow>(
          `SELECT ar.id, ar.correlation_id, ar.tool_name, ar.actor_id, ar.current_state, ar.risk_tier,
                  ar.ttl_expires_at, ar.created_at, ar.created_at::text AS created_at_pg,
                  ar.quorum_threshold,
                  (SELECT COUNT(*) FROM quorum_votes WHERE action_run_id = ar.id) AS votes_so_far
           FROM action_runs ar
           WHERE ar.current_state = $1
           ORDER BY ar.created_at ASC, ar.id ASC
           LIMIT $2`,
          [state, limitNum + 1],
        ));
      } else {
        ({ rows } = await pool.query<RunRow>(
          `SELECT ar.id, ar.correlation_id, ar.tool_name, ar.actor_id, ar.current_state, ar.risk_tier,
                  ar.ttl_expires_at, ar.created_at, ar.created_at::text AS created_at_pg,
                  ar.quorum_threshold,
                  (SELECT COUNT(*) FROM quorum_votes WHERE action_run_id = ar.id) AS votes_so_far
           FROM action_runs ar
           WHERE ar.current_state = $1
             AND (ar.created_at, ar.id) > ($2::timestamptz, $3::uuid)
           ORDER BY ar.created_at ASC, ar.id ASC
           LIMIT $4`,
          [state, cursor.created_at, cursor.id, limitNum + 1],
        ));
      }

      const hasMore = rows.length > limitNum;
      const page    = hasMore ? rows.slice(0, limitNum) : rows;
      const nextCursor = hasMore
        ? encodeCursor(page[page.length - 1]!.created_at_pg, page[page.length - 1]!.id)
        : null;

      res.status(200).json({
        runs: page.map(r => ({
          id:              r.id,
          correlation_id:  r.correlation_id,
          tool_name:       r.tool_name,
          actor_id:        r.actor_id,
          current_state:   r.current_state,
          risk_tier:       r.risk_tier,
          ttl_expires_at:  r.ttl_expires_at,
          created_at:      r.created_at,
          quorum_threshold: r.quorum_threshold,
          ...(r.quorum_threshold > 1 ? { votes_so_far: Number(r.votes_so_far) } : {}),
        })),
        next_cursor: nextCursor,
      });
    } catch (err) { next(err); }
  });

  return router;
}
