import type { RunAuditEvent } from './runAudit';

/** Plain sentences for the gateway's ESCALATED_* reason codes (policy/rules/*). */
const ESCALATION_TEXT: Record<string, string> = {
  ESCALATED_WRITE_ACTION: 'It is a write action. Writes always need a human approval.',
  ESCALATED_DESTRUCTIVE_ACTION:
    'It is a destructive action on an allowlisted resource. Destructive actions always need a human approval.',
  ESCALATED_RATE_CAP: 'The agent went over the per-minute limit for read calls to this tool.',
  ESCALATED_PII_OUT_OF_SCOPE:
    'The payload looks like it contains personal data, and this tool is not allowed to carry it.',
  ESCALATED_ADVISORY_SIGNAL: 'The advisory signal sent with the request had low confidence.',
};

export function escalationText(reason: string): string {
  return ESCALATION_TEXT[reason] ?? reason;
}

/**
 * Plain sentences for the gateway's BLOCKED_* reason codes (src/errors/codes.ts;
 * thresholds from policy/limits.ts). BLOCKED_DESTRUCTIVE is defined but no rule
 * emits it today.
 */
const BLOCK_TEXT: Record<string, string> = {
  BLOCKED_CIRCUIT_OPEN: 'The circuit breaker for this tool was tripped, so new calls are blocked until it resets.',
  BLOCKED_DESTRUCTIVE: 'Destructive actions are not allowed for this tool.',
  BLOCKED_SCHEMA_INVALID: 'The payload didn’t match the tool’s parameter schema.',
  BLOCKED_RESOURCE_NOT_ALLOWED:
    'The target isn’t on this tool’s resource allowlist, or it couldn’t be read from the payload.',
  BLOCKED_ESCALATION_CAP: 'The agent already had 10 or more escalations in the last 5 minutes.',
  BLOCKED_IDEMPOTENCY_GRIND: 'The agent started more than 50 new write or destructive runs in the last 10 minutes.',
};

/**
 * Plain sentences for the other reason codes the gateway writes to audit
 * metadata.reason, from where each is emitted (gateway src/):
 *  APPROVAL_EXPIRED            expired       state-machine: TTL passed (sweeper or a late approve)
 *  REJECTED_BY_APPROVER        rejected      state-machine: an approver's reject
 *  CATALOG_CHANGED             failed        state-machine: approve attempted after the catalog version changed
 *  EXECUTION_FAILED            failed        executor: connector returned an error (or a late failure after outcome_unknown)
 *  EXECUTION_OUTCOME_UNKNOWN   outcome_unknown executor: side-effecting call timed out / got a 5xx
 *  NOT_EXECUTED                failed        stale sweeper: executing run never claimed by the executor
 *  QUORUM_NOT_MET              failed        executor: votes re-counted below quorum at execution time
 *  IDEMPOTENCY_KEY_PAYLOAD_MISMATCH idempotency_mismatch  ActionService: key reused with another payload
 *  IDEMPOTENCY_MISMATCH_CAP    idempotency_mismatch_capped ActionService: 10 mismatches / actor / 5 min
 *  AUDIT_PROOF_FAILED          failed        executor: the audit log doesn't prove the run was authorised (also an API answer)
 *  EXECUTION_WINDOW_EXPIRED    failed        executor: the approval or auto-allow was too old to act on
 *  PAYLOAD_INTEGRITY_FAILED    (API response and log only today; never in audit metadata)
 *  RECEIPT_INVALID             (API answer only: a stored receipt's signature doesn't verify)
 * PAYLOAD_HASH_MISMATCH and the executor's BLOCKED_* failures depend on the
 * event, so they're handled in reasonText.
 */
const OTHER_TEXT: Record<string, string> = {
  APPROVAL_EXPIRED: 'Nobody approved or rejected it before its time limit ran out, so it can no longer run.',
  REJECTED_BY_APPROVER: 'An approver turned it down, so nothing ran.',
  CATALOG_CHANGED:
    'The tool catalog changed after it was proposed, so it couldn’t be approved under the rules it was proposed with. Nothing ran.',
  EXECUTION_FAILED: 'The tool call returned an error, so the action didn’t complete.',
  EXECUTION_OUTCOME_UNKNOWN:
    'The tool call timed out or got a server error, so it may or may not have taken effect. Check the target before retrying.',
  NOT_EXECUTED: 'The executor never picked it up in time, so it was marked failed without running.',
  QUORUM_NOT_MET: 'When it was about to run, it no longer had enough approval votes for its quorum, so it didn’t run.',
  IDEMPOTENCY_KEY_PAYLOAD_MISMATCH:
    'The agent reused this run’s idempotency key with a different payload. That request was refused; this run is unchanged.',
  IDEMPOTENCY_MISMATCH_CAP:
    'The agent sent 10 or more mismatched idempotency-key requests in 5 minutes, so it’s being refused for now.',
  PAYLOAD_INTEGRITY_FAILED: 'The stored payload failed its integrity check, so it can’t be shown or approved.',
  AUDIT_PROOF_FAILED:
    'Right before running, the gateway couldn’t prove from its audit log that this exact run was authorised, so it didn’t run.',
  EXECUTION_WINDOW_EXPIRED:
    'Its approval (or automatic allow) was too old by the time it was about to run, so it didn’t run. Propose it again if it’s still needed.',
  RECEIPT_INVALID: 'A stored receipt for this decision doesn’t carry a valid signature from the gateway, so it isn’t shown.',
};

/** Same code, different event: the executor re-checks right before running. */
const FAILED_TEXT: Record<string, string> = {
  PAYLOAD_HASH_MISMATCH:
    'Right before running, the stored payload failed its integrity check (it couldn’t be decrypted, or it no longer matched the approved payload), so it didn’t run.',
  BLOCKED_RESOURCE_NOT_ALLOWED:
    'Right before running, the target was no longer on this tool’s resource allowlist, so it didn’t run.',
  BLOCKED_CIRCUIT_OPEN: 'The circuit breaker for this tool tripped right before it ran, so it didn’t run.',
};

/**
 * A plain sentence for a reason code as it appears on an event; null when there
 * isn't one (show the code alone). eventType picks the right sentence where the
 * same code means different things on different events.
 */
export function reasonText(reason: string, eventType?: string): string | null {
  if (eventType === 'failed' && FAILED_TEXT[reason]) return FAILED_TEXT[reason];
  return ESCALATION_TEXT[reason] ?? BLOCK_TEXT[reason] ?? OTHER_TEXT[reason] ?? null;
}

export interface PolicyVerdict {
  rule: string;
  outcome: string;
  reason: string | null;
}

export interface Escalation {
  /** metadata.reason, the reason code the gateway recorded; null if none. */
  reason: string | null;
  /** metadata.policy, every rule's verdict in stored order; [] if none were stored. */
  verdicts: PolicyVerdict[];
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return typeof v === 'object' && v !== null && !Array.isArray(v) ? v as Record<string, unknown> : null;
}

/** metadata.reason, if the gateway recorded one. */
export function readReason(metadata: unknown): string | null {
  const meta = asRecord(metadata);
  return typeof meta?.['reason'] === 'string' ? meta['reason'] : null;
}

/** metadata.policy: every rule's verdict in stored order. Malformed entries are dropped, never guessed. */
export function readVerdicts(metadata: unknown): PolicyVerdict[] {
  const meta = asRecord(metadata);
  const policy = Array.isArray(meta?.['policy']) ? meta['policy'] as unknown[] : [];
  const verdicts: PolicyVerdict[] = [];
  for (const item of policy) {
    const v = asRecord(item);
    if (!v || typeof v['rule'] !== 'string' || typeof v['outcome'] !== 'string') continue;
    verdicts.push({ rule: v['rule'], outcome: v['outcome'], reason: typeof v['reason'] === 'string' ? v['reason'] : null });
  }
  return verdicts;
}

/** metadata.rejection_note on a rejected event (approver-written, stored as text). */
export function readRejectionNote(metadata: unknown): string | null {
  const meta = asRecord(metadata);
  const note = meta?.['rejection_note'];
  return typeof note === 'string' && note.length > 0 ? note : null;
}

/** Reads the run's `escalated` event. Anything malformed is dropped, never guessed. */
export function readEscalation(events: RunAuditEvent[]): Escalation | null {
  const ev = events.find(e => e.event_type === 'escalated');
  if (!ev) return null;
  return { reason: readReason(ev.metadata), verdicts: readVerdicts(ev.metadata) };
}

const OUTCOME_LABEL: Record<string, string> = { allow: 'Allow', escalate: 'Escalate', block: 'Block' };
export function verdictLabel(outcome: string): string {
  return OUTCOME_LABEL[outcome] ?? outcome;
}

export interface RunOutcome {
  kind: 'approved' | 'rejected' | 'expired' | 'failed' | 'other';
  /** Who decided (approved/rejected events carry the approver as actor_id). */
  by: string | null;
  at: string;
  reason: string | null;
}

const DECISIONS: Record<string, RunOutcome['kind']> = {
  approved: 'approved', rejected: 'rejected', expired: 'expired', failed: 'failed',
};

/** The decision that took the run out of pending_approval, from its audit trail. */
export function readOutcome(events: RunAuditEvent[]): RunOutcome | null {
  for (const ev of events) {
    const kind = DECISIONS[ev.event_type];
    if (!kind) continue;
    const meta = asRecord(ev.metadata);
    return {
      kind,
      by: kind === 'approved' || kind === 'rejected' ? ev.actor_id : null,
      at: ev.created_at,
      reason: typeof meta?.['reason'] === 'string' ? meta['reason'] : null,
    };
  }
  return null;
}
