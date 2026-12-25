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

/** Reads the run's `escalated` event. Anything malformed is dropped, never guessed. */
export function readEscalation(events: RunAuditEvent[]): Escalation | null {
  const ev = events.find(e => e.event_type === 'escalated');
  if (!ev) return null;
  const meta = asRecord(ev.metadata);
  const reason = typeof meta?.['reason'] === 'string' ? meta['reason'] : null;
  const policy = Array.isArray(meta?.['policy']) ? meta['policy'] as unknown[] : [];
  const verdicts: PolicyVerdict[] = [];
  for (const item of policy) {
    const v = asRecord(item);
    if (!v || typeof v['rule'] !== 'string' || typeof v['outcome'] !== 'string') continue;
    verdicts.push({ rule: v['rule'], outcome: v['outcome'], reason: typeof v['reason'] === 'string' ? v['reason'] : null });
  }
  return { reason, verdicts };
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
