-- execution_claimed_at: set by executor before making the GitHub call (two-phase claim).
-- execution_result: redacted API response written on execution_succeeded.
ALTER TABLE action_runs
  ADD COLUMN execution_claimed_at TIMESTAMPTZ NULL,
  ADD COLUMN execution_result      JSONB        NULL;

CREATE INDEX action_runs_executor_approved_idx
  ON action_runs (current_state, id)
  WHERE current_state = 'approved';

CREATE INDEX action_runs_executor_executing_idx
  ON action_runs (current_state, execution_claimed_at)
  WHERE current_state = 'executing' AND execution_claimed_at IS NULL;
