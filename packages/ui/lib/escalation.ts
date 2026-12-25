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

/** A plain sentence for an ESCALATED_* or BLOCKED_* code; null for codes without one (show the code alone). */
export function reasonText(reason: string): string | null {
  return ESCALATION_TEXT[reason] ?? BLOCK_TEXT[reason] ?? null;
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
