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
      const page    = hasMore ? rows.slice(0, limitNum) : rows;
      const lastRow = page[page.length - 1];
      const nextCursor = hasMore && lastRow
        ? encodeCursor(
            sortRaw === 'updated_at_desc' ? lastRow.updated_at_pg : lastRow.created_at_pg,
            lastRow.id,
          )
        : null;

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
      });
    } catch (err) { next(err); }
  });

  return router;
}
