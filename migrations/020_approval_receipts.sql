-- Add receipt_write_failed to audit_events event_type CHECK constraint.
ALTER TABLE audit_events
  DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;

ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type CHECK (event_type IN (
    'approval_hash_mismatch','approved','blocked','detail_viewed','escalated',
    'executed','executing','expired','failed','idempotency_mismatch',
    'idempotency_mismatch_capped','identity_committed','identity_created',
    'identity_disabled','identity_rotated','outcome_unknown','proposed',
    'receipt_write_failed','rejected'
  ));

CREATE TABLE approval_receipts (
  correlation_id  VARCHAR(64) PRIMARY KEY
                  REFERENCES action_runs(correlation_id) ON DELETE RESTRICT,
  decision        TEXT        NOT NULL CHECK (decision IN ('approved','rejected')),
  receipt_json    JSONB       NOT NULL,
  signature       TEXT        NOT NULL,
  key_id          TEXT        NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION approval_receipts_immutable()
  RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'approval_receipts: rows are immutable';
  RETURN NULL;
END;
$$;

CREATE TRIGGER approval_receipts_no_mutate
  BEFORE UPDATE OR DELETE ON approval_receipts
  FOR EACH ROW EXECUTE FUNCTION approval_receipts_immutable();

GRANT SELECT, INSERT ON approval_receipts TO agentgate_app;
GRANT SELECT           ON approval_receipts TO agentgate_verifier;
