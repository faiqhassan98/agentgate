-- 033 — an index for the retention purge.
--
-- The sweeper deletes finished runs whose retention_delete_at has passed, every sweep
-- (5 s by default). No index covered that column, so each sweep read every finished run
-- in the table, due or not.
--
-- The index holds exactly the runs the purge may ever delete: the finished states with a
-- deletion date. Ordered by that date, so a purge reads the due ones and stops. terminal_at
-- is in it for the other half of the condition: a run that is due but still inside the
-- minimum retention (retention_policy.min_days, migration 026) is passed over in the index,
-- without reading its row.
--
-- Lock: a plain CREATE INDEX (migrations run in a transaction, so not CONCURRENTLY). It
-- blocks every write to action_runs until it commits (proposals, decisions, executions,
-- sweeps); reads go on. Stop every gateway instance first (docs/operations.md,
-- "Upgrading to migration 033").

CREATE INDEX action_runs_retention_due
  ON action_runs (retention_delete_at, terminal_at)
  WHERE retention_delete_at IS NOT NULL
    AND current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired');
