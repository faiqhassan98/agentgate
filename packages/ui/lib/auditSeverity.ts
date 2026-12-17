export type AuditSeverity = 'critical' | 'warning' | 'info' | 'neutral';

const CRITICAL = new Set(['approval_hash_mismatch']);
const WARNING = new Set([
  'idempotency_mismatch',
  'idempotency_mismatch_capped',
  'outcome_unknown',
  'failed',
]);
const INFO = new Set(['blocked', 'escalated', 'rejected', 'expired']);

export function auditSeverity(eventType: string): AuditSeverity {
  if (CRITICAL.has(eventType)) return 'critical';
  if (WARNING.has(eventType)) return 'warning';
  if (INFO.has(eventType)) return 'info';
  return 'neutral';
}
