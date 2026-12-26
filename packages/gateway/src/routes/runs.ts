import express from 'express';
import type { Pool } from 'pg';
import { requireRole } from '../auth/middleware';
import type { ToolCatalog } from '../tools/registry';
import { resolveTarget } from '../tools/target';
import { ReasonCode } from '../errors/codes';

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

/**
 * Who made the run's human decision. Approved: approved_by, which the DB only
 * lets change on a real pending_approval → approved transition. Rejected: the
 * rejecting approver, only for REJECTED_BY_APPROVER; a PAYLOAD_HASH_MISMATCH
 * rejection is the gateway refusing someone's approval, not their rejection.
 */
function decidedBy(r: { decision_type: string | null; decision_actor: string | null; decision_reason: string | null; approved_by: string | null }): string | null {
  if (r.decision_type === 'approved') return r.approved_by;
  if (r.decision_type === 'rejected' && r.decision_reason === ReasonCode.REJECTED_BY_APPROVER) return r.decision_actor;
  return null;
}

export function runsRouter(pool: Pool, catalog: ToolCatalog): express.Router {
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
        ttl_expires_at: Date | null; created_at: Date; updated_at: Date;
        created_at_pg: string; // raw PG text with µs precision, used for the cursor
        updated_at_pg: string;
        approved_by: string | null;
        payload_hash: string;
        quorum_threshold: number;
        votes_so_far: string; // COUNT(*) comes back as string from pg
        proposed_payload_redacted: unknown; // already-redacted payload; never the encrypted one
        decision_type: string | null;       // 'approved' | 'rejected' | null
        decision_actor: string | null;
        decision_reason: string | null;
        decision_at: Date | null;
      };

      const orderClause = sortRaw === 'updated_at_desc'
        ? 'ORDER BY ar.updated_at DESC, ar.id DESC'
        : 'ORDER BY ar.created_at ASC, ar.id ASC';

      const selectCols = `ar.id, ar.correlation_id, ar.tool_name, ar.actor_id, ar.current_state, ar.risk_tier,
                  ar.ttl_expires_at, ar.created_at, ar.updated_at,
                  ar.created_at::text AS created_at_pg, ar.updated_at::text AS updated_at_pg,
                  ar.approved_by, ar.payload_hash, ar.quorum_threshold,
                  (SELECT COUNT(*) FROM quorum_votes WHERE action_run_id = ar.id) AS votes_so_far,
                  prop.payload_redacted AS proposed_payload_redacted,
                  dec.event_type AS decision_type, dec.actor_id AS decision_actor,
                  dec.reason AS decision_reason, dec.created_at AS decision_at`;

      // The target resource comes from the redacted payload on the run's
      // `proposed` audit event (idx_audit_events_run_seq). The list never
      // decrypts payloads and never goes through the detail route, which
      // would write detail_viewed events.
      const proposedJoin = `LEFT JOIN LATERAL (
             SELECT ae.payload_redacted FROM audit_events ae
             WHERE ae.action_run_id = ar.id AND ae.event_type = 'proposed'
             ORDER BY ae.seq_no ASC LIMIT 1
           ) prop ON true`;

      // The run's human decision, if it had one: its last approved or rejected
      // audit event (same index). Runs that moved on to executing, executed,
      // failed or outcome_unknown keep their approved event, so they keep it.
      const decisionJoin = `LEFT JOIN LATERAL (
             SELECT ae.event_type, ae.actor_id, ae.metadata->>'reason' AS reason, ae.created_at
             FROM audit_events ae
             WHERE ae.action_run_id = ar.id AND ae.event_type IN ('approved', 'rejected')
             ORDER BY ae.seq_no DESC LIMIT 1
           ) dec ON true`;

      let rows: RunRow[];
      if (cursor === null) {
        ({ rows } = await pool.query<RunRow>(
          `SELECT ${selectCols}
           FROM action_runs ar
           ${proposedJoin}
           ${decisionJoin}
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
           ${proposedJoin}
           ${decisionJoin}
           WHERE ar.current_state = ANY($1::text[])
             AND (${cursorCol}, ar.id) ${cursorOp} ($2::timestamptz, $3::uuid)
           ${orderClause}
           LIMIT $4`,
          [states, cursor.created_at, cursor.id, limitNum + 1],
        ));
      }

      const hasMore = rows.length > limitNum;
      const page    = hasMore ? rows.slice(0, limitNum) : rows;
      const lastRow = page[page.length - 1];
      const nextCursor = hasMore && lastRow
        ? encodeCursor(
            sortRaw === 'updated_at_desc' ? lastRow.updated_at_pg : lastRow.created_at_pg,
            lastRow.id,
          )
        : null;

      res.status(200).json({
        runs: page.map(r => ({
          id:               r.id,
          correlation_id:   r.correlation_id,
          tool_name:        r.tool_name,
          actor_id:         r.actor_id,
          current_state:    r.current_state,
          risk_tier:        r.risk_tier,
          ttl_expires_at:   r.ttl_expires_at,
          created_at:       r.created_at,
          updated_at:       r.updated_at,
          approved_by:      r.approved_by,
          // The binding hash (sha256 of the canonical tool, catalog version and
          // payload). Approver-only like the whole route; the UI checks a
          // receipt's binding_hash against it.
          payload_hash:     r.payload_hash,
          quorum_threshold: r.quorum_threshold,
          ...(r.quorum_threshold > 1 ? { votes_so_far: Number(r.votes_so_far) } : {}),
          target:           resolveTarget(catalog.lookup(r.tool_name), r.proposed_payload_redacted),
          decided_by:       decidedBy(r),
          decided_at:       r.decision_at ?? null,
        })),
        next_cursor: nextCursor,
      });
    } catch (err) { next(err); }
  });

  return router;
}
