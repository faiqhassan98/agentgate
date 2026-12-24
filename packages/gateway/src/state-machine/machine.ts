import { ReasonCode } from '../errors/codes';

export type State =
  | 'proposed'
  | 'pending_approval'
  | 'approved'
  | 'executing'
  | 'executed'
  | 'failed'
  | 'blocked'
  | 'rejected'
  | 'expired'
  | 'outcome_unknown';

export const TERMINAL_STATES: ReadonlySet<State> = new Set([
  'executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown',
]);

export type Event =
  | { type: 'policy_allow' }
  | { type: 'policy_escalate'; reason: ReasonCode }
  | { type: 'policy_block'; reason: ReasonCode }
  | { type: 'approve'; approverId: string; payloadHash: string; now: Date }
  | { type: 'reject'; approverId: string }
  | { type: 'expire'; now: Date }
  | { type: 'start_execution'; payloadHash: string }
  | { type: 'execution_succeeded' }
  | { type: 'execution_failed'; error: string }
  | { type: 'catalog_mismatch' }
  | { type: 'mark_stale' }
  | { type: 'execution_outcome_unknown' };

/**
 * Repository-layer input variant: approve and expire omit `now` because the
 * repository injects it from the DB (clock_timestamp() read in the same query
 * as the row lock). The machine Event type keeps `now: Date` REQUIRED so the
 * pure transition function is never called with undefined time.
 */
export type RepositoryEvent =
  | { type: 'policy_allow' }
  | { type: 'policy_escalate'; reason: ReasonCode }
  | { type: 'policy_block'; reason: ReasonCode }
  | { type: 'approve'; approverId: string; payloadHash: string }
  | { type: 'reject'; approverId: string }
  | { type: 'expire' }
  | { type: 'start_execution'; payloadHash: string }
  | { type: 'execution_succeeded' }
  | { type: 'execution_failed'; error: string }
  | { type: 'catalog_mismatch' }
  | { type: 'mark_stale' }
  | { type: 'execution_outcome_unknown' };

/** The facts about a run that transitions are allowed to depend on. */
export interface RunSnapshot {
  state: State;
  actorId: string;
  payloadHash: string;          // hash bound at proposal time
  ttlExpiresAt: Date | null;
  approvedBy: string | null;
  autoAllowed: boolean;         // true iff deterministic policy allowed without human
}

export type TransitionResult =
  | { ok: true; next: RunSnapshot; auditEvent: AuditEventType; reason?: ReasonCode }
  | { ok: false; reason: ReasonCode };

export type AuditEventType =
  | 'proposed' | 'executing' | 'escalated' | 'blocked' | 'approved' | 'rejected'
  | 'expired' | 'executed' | 'failed' | 'outcome_unknown';

const fail = (reason: ReasonCode): TransitionResult => ({ ok: false, reason });

/**
 * Pure transition function. No I/O. The repository applies the result with a
 * compare-and-set on `current_state`, so concurrent callers cannot both win.
 */
export function transition(run: RunSnapshot, ev: Event): TransitionResult {
  const to = (state: State, auditEvent: AuditEventType, patch: Partial<RunSnapshot> = {}, reason?: ReasonCode): TransitionResult =>
    ({ ok: true, next: { ...run, ...patch, state }, auditEvent, reason });

  // outcome_unknown accepts late execution results before the terminal guard.
  if (run.state === 'outcome_unknown') {
    if (ev.type === 'execution_succeeded') return to('executed', 'executed');
    if (ev.type === 'execution_failed') return to('failed', 'failed', {}, ReasonCode.EXECUTION_FAILED);
    return fail(ReasonCode.INVALID_TRANSITION);
  }

  if (TERMINAL_STATES.has(run.state)) return fail(ReasonCode.INVALID_TRANSITION);

  switch (run.state) {
    case 'proposed':
      if (ev.type === 'policy_allow') return to('executing', 'executing', { autoAllowed: true });
      if (ev.type === 'policy_escalate') return to('pending_approval', 'escalated', {}, ev.reason);
      if (ev.type === 'policy_block') return to('blocked', 'blocked', {}, ev.reason);
      break;

    case 'pending_approval':
      if (ev.type === 'catalog_mismatch') return to('failed', 'failed', {}, ReasonCode.CATALOG_CHANGED);
      if (ev.type === 'expire') {
        if (!run.ttlExpiresAt || ev.now < run.ttlExpiresAt) break;
        return to('expired', 'expired', {}, ReasonCode.APPROVAL_EXPIRED);
      }
      if (ev.type === 'reject') return to('rejected', 'rejected', {}, ReasonCode.REJECTED_BY_APPROVER);
      if (ev.type === 'approve') {
        if (ev.approverId === run.actorId) return fail(ReasonCode.SELF_APPROVAL_FORBIDDEN);
        if (!run.ttlExpiresAt || ev.now >= run.ttlExpiresAt)
          return to('expired', 'expired', {}, ReasonCode.APPROVAL_EXPIRED);
        if (ev.payloadHash !== run.payloadHash)
          return to('rejected', 'rejected', {}, ReasonCode.PAYLOAD_HASH_MISMATCH);
        return to('approved', 'approved', { approvedBy: ev.approverId });
      }
      break;

    case 'approved':
      if (ev.type === 'start_execution') {
        if (ev.payloadHash !== run.payloadHash) return to('failed', 'failed', {}, ReasonCode.PAYLOAD_HASH_MISMATCH);
        return to('executing', 'executing');
      }
      // Executor can fail a run before execution starts (e.g., ciphertext integrity check failed).
      if (ev.type === 'execution_failed') return to('failed', 'failed', {}, ReasonCode.EXECUTION_FAILED);
      break;

    case 'executing':
      if (ev.type === 'execution_succeeded') return to('executed', 'executed');
      if (ev.type === 'execution_failed') return to('failed', 'failed', {}, ReasonCode.EXECUTION_FAILED);
      if (ev.type === 'mark_stale') return to('outcome_unknown', 'outcome_unknown');
      // Connector could not tell whether a side-effecting call took effect (timeout / network / 5xx).
      if (ev.type === 'execution_outcome_unknown') return to('outcome_unknown', 'outcome_unknown', {}, ReasonCode.EXECUTION_OUTCOME_UNKNOWN);
      break;
  }
  return fail(ReasonCode.INVALID_TRANSITION);
}
