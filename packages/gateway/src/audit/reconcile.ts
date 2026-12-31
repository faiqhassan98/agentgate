import type { PoolClient } from 'pg';
import { AUDIT_EVENT_MAX_BYTES } from '../db/sizeLimits';

export interface ReconcileRow {
  runId: string;
  runState: string;
  lastAuditTo: string;
}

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
  const { rows } = await client.query<{
    run_id: string; run_state: string; last_audit_to: string;
  }>(
    `SELECT ar.id AS run_id,
            ar.current_state AS run_state,
            last_ev.last_to   AS last_audit_to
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
     WHERE ar.current_state <> last_ev.last_to`,
  );
  return rows.map(r => ({
    runId: r.run_id,
    runState: r.run_state,
    lastAuditTo: r.last_audit_to,
  }));
}
