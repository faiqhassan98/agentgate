import type { PoolClient } from 'pg';
import { AUDIT_EVENT_MAX_BYTES } from '../db/sizeLimits';

export interface ReconcileRow {
  runId: string;
  runState: string;
  lastAuditTo: string;
}

/** Most mismatches listed; the rest are only counted. */
export const MISMATCHES_LISTED = 1000;

/**
 * Finds runs whose current_state disagrees with the 'to' field of their most
 * recent state-changing audit event.
 *
 * State-changing events are those written by applyEventTx — they carry
 * metadata->>'to'.  Non-state-changing events (proposed, idempotency_mismatch,
 * idempotency_mismatch_capped, approval_hash_mismatch) have no 'to' field and
 * are excluded by the `metadata ? 'to'` filter.
 *
 * A non-empty result means a run's state was changed outside the application
 * path (direct SQL, trigger bypass, etc.).
 */
export async function reconcileRunsWithChain(client: PoolClient): Promise<ReconcileRow[]> {
  return (await reconcileSummary(client)).listed;
}

/** The first MISMATCHES_LISTED of them, and how many there are (the junk in a database never decides what is loaded here). */
export async function reconcileSummary(client: PoolClient): Promise<{ listed: ReconcileRow[]; total: number }> {
  const { rows } = await client.query<{
    run_id: string; run_state: string; last_audit_to: string; total: string;
  }>(
    `SELECT ar.id AS run_id,
            ar.current_state AS run_state,
            left(last_ev.last_to, 64) AS last_audit_to,
            count(*) OVER ()  AS total
     FROM action_runs ar
     CROSS JOIN LATERAL (
       SELECT metadata->>'to' AS last_to
       FROM audit_events
       WHERE action_run_id = ar.id
         AND metadata ? 'to'
         -- An event over the size limit (migration 032) is junk: never read.
         AND byte_size <= ${AUDIT_EVENT_MAX_BYTES}
       ORDER BY seq_no DESC
       LIMIT 1
     ) last_ev
     WHERE ar.current_state <> last_ev.last_to
     ORDER BY ar.id
     LIMIT ${MISMATCHES_LISTED}`,
  );
  const listed = rows.map(r => ({
    runId: r.run_id,
    runState: r.run_state,
    lastAuditTo: r.last_audit_to,
  }));
  return { listed, total: Number(rows[0]?.total ?? 0) };
}
