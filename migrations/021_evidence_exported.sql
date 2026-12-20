-- Add evidence_exported to audit_events event_type CHECK constraint.
ALTER TABLE audit_events
  DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;

ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type CHECK (event_type IN (
    'approval_hash_mismatch','approved','blocked','detail_viewed','escalated',
    'evidence_exported',
    'executed','executing','expired','failed','idempotency_mismatch',
    'idempotency_mismatch_capped','identity_committed','identity_created',
    'identity_disabled','identity_rotated','outcome_unknown','proposed',
    'receipt_write_failed','rejected'
  ));
