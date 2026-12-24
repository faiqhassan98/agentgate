export type AuditSeverity = 'danger' | 'warning' | 'success' | 'neutral';

// Needs a look: the outcome is uncertain or the request didn't match what was approved.
const WARNING = new Set([
  'escalated',
  'outcome_unknown',
  'approval_hash_mismatch',
  'idempotency_mismatch',
  'idempotency_mismatch_capped',
]);
// The action did not happen.
const DANGER = new Set(['rejected', 'blocked', 'failed']);
// The action went ahead.
const SUCCESS = new Set(['approved', 'executed']);

export function auditSeverity(eventType: string): AuditSeverity {
  if (WARNING.has(eventType)) return 'warning';
  if (DANGER.has(eventType)) return 'danger';
  if (SUCCESS.has(eventType)) return 'success';
  return 'neutral';
}
