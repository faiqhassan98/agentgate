-- 011 — CHECK constraints, selective indexes, and column drops
-- WARNING: This migration drops audit_events.id and pending_approval.payload_preview.
--          Wipe and recreate your dev DB before applying.

BEGIN;

-- ---------------------------------------------------------------------------
-- CHECK constraints: action_runs.current_state
-- ---------------------------------------------------------------------------
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_current_state
  CHECK (current_state IN (
    'proposed', 'pending_approval', 'approved',
    'executing', 'executed', 'failed',
    'blocked', 'rejected', 'expired'
  ));

-- ---------------------------------------------------------------------------
-- CHECK constraints: hash columns must be exactly 64 lowercase hex digits
-- ---------------------------------------------------------------------------
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_payload_hash
  CHECK (payload_hash ~ '^[0-9a-f]{64}$');

ALTER TABLE pending_approval
  ADD CONSTRAINT chk_pending_approval_payload_hash
  CHECK (payload_hash ~ '^[0-9a-f]{64}$');

ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_payload_hash
  CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT chk_audit_events_prev_event_hash
  CHECK (prev_event_hash ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT chk_audit_events_event_hash
  CHECK (event_hash ~ '^[0-9a-f]{64}$');

ALTER TABLE audit_chain_head
  ADD CONSTRAINT chk_audit_chain_head_event_hash
  CHECK (event_hash ~ '^[0-9a-f]{64}$');

-- ---------------------------------------------------------------------------
-- CHECK constraints: audit_events.event_type
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type
  CHECK (event_type IN (
    'proposed', 'executing', 'escalated', 'blocked',
    'approved', 'rejected', 'expired', 'executed', 'failed',
    'idempotency_mismatch'
  ));

-- ---------------------------------------------------------------------------
-- Indexes
-- ---------------------------------------------------------------------------

-- Fast TTL expiry sweep for pending approvals
CREATE INDEX idx_action_runs_ttl ON action_runs (ttl_expires_at)
  WHERE current_state = 'pending_approval';

-- Rate cap window lookups
CREATE INDEX idx_rate_cap_window_start ON rate_cap (window_start);

-- Audit chain reads: loading a run's event sequence
CREATE INDEX idx_audit_events_run_seq ON audit_events (action_run_id, seq_no);

-- ---------------------------------------------------------------------------
-- Drop unused columns
-- ---------------------------------------------------------------------------

-- audit_events.id — seq_no is the primary key; the UUID was never exposed externally
ALTER TABLE audit_events DROP COLUMN id;

-- pending_approval.payload_preview — redacted view is in audit_events.payload_redacted
ALTER TABLE pending_approval DROP COLUMN payload_preview;

COMMIT;
