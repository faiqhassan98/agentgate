import type { Pool, PoolClient } from 'pg';
import type { KeyRing } from '../config';
import { ReasonCode } from '../errors/codes';
import { appendAuditEvent } from '../audit/writer';
import type { TxAudit } from '../audit/TxAudit';
import { connectFromPool } from '../db/pool';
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
 * Low-level: applies one event inside the caller's already-open transaction.
 * Does NOT call BEGIN / COMMIT / ROLLBACK — the caller owns those.
 * extraMetadata is merged into the audit event's metadata (e.g. policy verdicts).
 */
/**
 * Low-level: applies one event inside the caller's already-open transaction.
 * Does NOT call BEGIN / COMMIT / ROLLBACK — the caller owns those.
 * extraMetadata is merged into the audit event's metadata (e.g. policy verdicts).
 * If txAudit is supplied the audit event is collected for deferred flush rather
 * than appended immediately, keeping the chain-head lock window short.
 */
export async function applyEventTx(
  client: PoolClient, runId: string, ev: Event, auditKey: KeyRing<string>,
  extraMetadata?: Record<string, unknown>,
  txAudit?: TxAudit,
): Promise<ApplyResult> {
  const { rows } = await client.query<Row>(
    'SELECT id, tool_name, actor_id, payload_hash, current_state, ttl_expires_at, approved_by FROM action_runs WHERE id = $1',
    [runId],
  );
  if (!rows[0]) return { ok: false, reason: ReasonCode.INVALID_TRANSITION };
  const run = rows[0];

  const res = transition(snapshot(run), ev);
  if (!res.ok) return res;

  // NULL out the encrypted payload once it can no longer be needed: terminal states and
  // 'blocked' (never executed). Keep it for 'approved' (executor needs it) and 'executing'.
  const erasePayload = ['executed', 'failed', 'rejected', 'expired', 'blocked'].includes(res.next.state);
  const upd = await client.query(
    `UPDATE action_runs
        SET current_state = $1, approved_by = $2, updated_at = NOW()
            ${erasePayload ? ', payload_encrypted = NULL' : ''}
      WHERE id = $3 AND current_state = $4 RETURNING id`,
    [res.next.state, res.next.approvedBy, runId, run.current_state]);
  if (upd.rowCount !== 1) return { ok: false, reason: ReasonCode.STATE_CONFLICT };

  if (run.current_state === 'pending_approval') {
    await client.query('DELETE FROM pending_approval WHERE action_run_id = $1', [runId]);
  }

  const auditInput = {
    actionRunId: runId, eventType: res.auditEvent, actorId: actorFor(ev, run.actor_id),
    toolName: run.tool_name, payloadHash: run.payload_hash,
    // Built-in fields (from/to/reason) are placed LAST so extraMetadata cannot overwrite them.
    metadata: { ...extraMetadata, from: run.current_state, to: res.next.state, reason: res.reason ?? null },
  };
  if (txAudit) {
    txAudit.collect(auditInput);
  } else {
    await appendAuditEvent(client, auditInput, auditKey, new Date());
  }

  return { ok: true, state: res.next.state, reason: res.reason };
}

/**
 * High-level wrapper: opens its own transaction, calls applyEventTx, then
 * commits on success or rolls back on failure / error.
 */
export async function applyEvent(
  pool: Pool, runId: string, ev: Event, auditKey: KeyRing<string>,
): Promise<ApplyResult> {
  const client = await connectFromPool(pool);
  try {
    await client.query('BEGIN');
    const result = await applyEventTx(client, runId, ev, auditKey);
    if (result.ok) {
      await client.query('COMMIT');
    } else {
      await client.query('ROLLBACK');
    }
    return result;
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
