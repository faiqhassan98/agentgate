-- 012 — outcome_unknown state, stale-executing index
-- Idempotent-safe: DROP CONSTRAINT IF EXISTS before re-adding.

BEGIN;

-- ---------------------------------------------------------------------------
-- action_runs.current_state: add outcome_unknown
-- ---------------------------------------------------------------------------
ALTER TABLE action_runs DROP CONSTRAINT IF EXISTS chk_action_runs_current_state;
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_current_state
  CHECK (current_state IN (
    'proposed', 'pending_approval', 'approved',
    'executing', 'executed', 'failed',
    'blocked', 'rejected', 'expired', 'outcome_unknown'
  ));

-- ---------------------------------------------------------------------------
-- audit_events.event_type: add outcome_unknown
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type
  CHECK (event_type IN (
    'proposed', 'executing', 'escalated', 'blocked',
    'approved', 'rejected', 'expired', 'executed', 'failed',
    'idempotency_mismatch', 'outcome_unknown'
  ));

-- ---------------------------------------------------------------------------
-- Index for stale-executing sweep (mark_stale event)
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_action_runs_stale_executing ON action_runs (updated_at)
  WHERE current_state = 'executing';

COMMIT;
