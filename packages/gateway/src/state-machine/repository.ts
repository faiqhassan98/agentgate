import type { Pool } from 'pg';
import { ReasonCode } from '../errors/codes';
import { appendAuditEvent } from '../audit/writer';
import { Event, RunSnapshot, State, TERMINAL_STATES, transition } from './machine';

interface Row {
  id: string; tool_name: string; actor_id: string; payload_hash: string;
  current_state: State; ttl_expires_at: Date | null; approved_by: string | null;
}

const snapshot = (r: Row): RunSnapshot => ({
  state: r.current_state, actorId: r.actor_id, payloadHash: r.payload_hash,
  ttlExpiresAt: r.ttl_expires_at, approvedBy: r.approved_by,
  autoAllowed: false,
});

export type ApplyResult =
  | { ok: true; state: State; reason?: ReasonCode }
  | { ok: false; reason: ReasonCode };

/**
 * Applies one event to one run: pure transition → compare-and-set UPDATE →
 * audit append → queue cleanup, all in one transaction. If another caller
 * changed the state first, the CAS matches zero rows and we return STATE_CONFLICT.
 */
export async function applyEvent(pool: Pool, runId: string, ev: Event, auditKey: string): Promise<ApplyResult> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query<Row>('SELECT * FROM action_runs WHERE id = $1', [runId]);
    if (!rows[0]) throw new Error(`run ${runId} not found`);
    const run = rows[0];

    const res = transition(snapshot(run), ev);
    if (!res.ok) { await client.query('ROLLBACK'); return res; }

    const upd = await client.query(
      `UPDATE action_runs SET current_state = $1, approved_by = $2, updated_at = NOW()
        WHERE id = $3 AND current_state = $4 RETURNING id`,
      [res.next.state, res.next.approvedBy, runId, run.current_state]);
    if (upd.rowCount !== 1) { await client.query('ROLLBACK'); return { ok: false, reason: ReasonCode.STATE_CONFLICT }; }

    if (run.current_state === 'pending_approval') {
      await client.query('DELETE FROM pending_approval WHERE action_run_id = $1', [runId]);
    }

    await appendAuditEvent(client, {
      actionRunId: runId, eventType: res.auditEvent, actorId: actorFor(ev, run.actor_id),
      toolName: run.tool_name, payloadHash: run.payload_hash,
      metadata: { from: run.current_state, to: res.next.state, reason: res.reason ?? null },
    }, auditKey);

    await client.query('COMMIT');
    return { ok: true, state: res.next.state, reason: res.reason };
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}

function actorFor(ev: Event, runActor: string): string {
  return ev.type === 'approve' || ev.type === 'reject' ? ev.approverId : runActor;
}

export const isTerminal = (s: State) => TERMINAL_STATES.has(s);
