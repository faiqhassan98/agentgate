-- Drop the pending_approval table (migration 015).
--
-- pending_approval was INSERTed when a run entered the pending_approval state
-- and DELETEd in the same transaction that resolved it. It was never read by
-- production code — all approval-queue queries already hit action_runs directly.
-- The table is therefore denormalized state that can only drift.
--
-- A partial index on action_runs replaces the table for queue listing and the
-- sweeper (sweepExpiredApprovals already queries action_runs; the index makes
-- that query cheap).

DROP TABLE IF EXISTS pending_approval;

CREATE INDEX IF NOT EXISTS idx_action_runs_pending_approval
  ON action_runs (ttl_expires_at)
  WHERE current_state = 'pending_approval';
