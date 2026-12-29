import type { Pool, PoolClient } from 'pg';
import type { KeyRing } from '../config';
import { ReasonCode } from '../errors/codes';
import { appendAuditEvent } from '../audit/writer';
import type { TxAudit } from '../audit/TxAudit';
import { withClient } from '../db/pool';
import { Event, RepositoryEvent, RunSnapshot, State, TERMINAL_STATES, transition } from './machine';
import type { Clock } from '../clock';
import { SafeMessageError } from '../logging/safeError';

/** Config consumed by the repository layer. GatewayConfig satisfies this structurally. */
export interface RepoConfig {
  auditHmacKeys: KeyRing<string>;
  retentionDays: number;
}

interface Row {
  id: string; tool_name: string; actor_id: string; payload_hash: string;
  current_state: State; ttl_expires_at: Date | null; approved_by: string | null;
  correlation_id: string; db_now: Date;
}

/**
 * Builds a full machine Event from a RepositoryEvent by injecting DB-derived time
 * into approve/expire events. The machine's `now: Date` stays REQUIRED so the
 * pure transition function is never called with undefined time.
 *
 * Fail-closed: if the DB clock read returns something that is not a valid Date,
 * we throw rather than pass undefined to the machine (which would make
 * `undefined >= ttlExpiresAt` evaluate to false, silently approving expired runs).
 */
function withDbNow(ev: RepositoryEvent, dbNow: Date): Event {
  if (!(dbNow instanceof Date) || isNaN(dbNow.getTime())) {
    throw new SafeMessageError('repository: DB clock unavailable — cannot determine TTL for approve/expire event');
  }
  if (ev.type === 'approve') return { ...ev, now: dbNow };
  if (ev.type === 'expire') return { ...ev, now: dbNow };
  return ev as Event;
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
 * If txAudit is supplied the audit event is collected for deferred flush rather
 * than appended immediately, keeping the chain-head lock window short.
 */
export async function applyEventTx(
  client: PoolClient, runId: string, ev: RepositoryEvent, repoConfig: RepoConfig,
  extraMetadata?: Record<string, unknown>,
  txAudit?: TxAudit,
  clock?: Clock,
  reasonOverride?: ReasonCode,
): Promise<ApplyResult> {
  const { rows } = await client.query<Row>(
    `SELECT id, tool_name, actor_id, payload_hash, current_state, ttl_expires_at, approved_by,
            correlation_id, clock_timestamp() AS db_now
     FROM action_runs WHERE id = $1`,
    [runId],
  );
  if (!rows[0]) return { ok: false, reason: ReasonCode.INVALID_TRANSITION };
  const run = rows[0];

  const resolvedEv = withDbNow(ev, run.db_now);
  const res = transition(snapshot(run), resolvedEv);
  if (!res.ok) return res;

  // NULL out the encrypted payload once it can no longer be needed: terminal states and
  // 'blocked' (never executed). Keep it for 'approved' (executor needs it) and 'executing'.
  const erasePayload = ['executed', 'failed', 'rejected', 'expired', 'blocked', 'outcome_unknown'].includes(res.next.state);
  // outcome_unknown is pre-terminal: it can still receive late results, so retention_delete_at
  // must not be set here — it will be set when the final executed/failed state is reached.
  const isTerminal = TERMINAL_STATES.has(res.next.state) && res.next.state !== 'outcome_unknown';

  const params: unknown[] = [res.next.state, res.next.approvedBy, runId, run.current_state];
  let retentionSql = '';
  if (isTerminal) {
    params.push(repoConfig.retentionDays);
    retentionSql = `, retention_delete_at = clock_timestamp() + make_interval(days => $${params.length}::integer)`;
  }

  const upd = await client.query(
    `UPDATE action_runs
        SET current_state = $1, approved_by = $2, updated_at = clock_timestamp()
            ${erasePayload ? ', payload_encrypted = NULL' : ''}
            ${retentionSql}
      WHERE id = $3 AND current_state = $4 RETURNING id`,
    params);
  if (upd.rowCount !== 1) return { ok: false, reason: ReasonCode.STATE_CONFLICT };

  // Inject {late: true} when the run was in outcome_unknown before this event.
  const isLate = run.current_state === 'outcome_unknown';
  const auditInput = {
    actionRunId: runId, correlationId: run.correlation_id, eventType: res.auditEvent, actorId: actorFor(ev, run.actor_id),
    toolName: run.tool_name, payloadHash: run.payload_hash,
    // Built-in fields (from/to/reason) are placed LAST so extraMetadata cannot overwrite them.
    metadata: {
      ...(isLate ? { late: true } : {}),
      ...extraMetadata,
      from: run.current_state, to: res.next.state,
      reason: reasonOverride ?? res.reason ?? null,
    },
  };
  if (txAudit) {
    txAudit.collect(auditInput);
  } else {
    await appendAuditEvent(client, auditInput, repoConfig.auditHmacKeys, clock);
  }

  return { ok: true, state: res.next.state, reason: res.reason };
}

/**
 * High-level wrapper: opens its own transaction, calls applyEventTx, then
 * commits on success or rolls back on failure / error.
 * extraMetadata is merged into the audit event's metadata (e.g. via: 'slack').
 */
export async function applyEvent(
  pool: Pool, runId: string, ev: RepositoryEvent, repoConfig: RepoConfig,
  clock?: Clock,
  extraMetadata?: Record<string, unknown>,
): Promise<ApplyResult> {
  return withClient(pool, async client => {
    try {
      await client.query('BEGIN');
      const result = await applyEventTx(client, runId, ev, repoConfig, extraMetadata, undefined, clock);
      if (result.ok) {
        await client.query('COMMIT');
      } else {
        await client.query('ROLLBACK');
      }
      return result;
    } catch (e) {
      // Keep the original error: on a dead connection ROLLBACK fails too.
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw e;
    }
  });
}

function actorFor(ev: RepositoryEvent, runActor: string): string {
  return ev.type === 'approve' || ev.type === 'reject' ? ev.approverId : runActor;
}

export const isTerminal = (s: State) => TERMINAL_STATES.has(s);

// Exported for unit testing only — do not use in application code.
export { withDbNow as withDbNow_TEST_ONLY };
