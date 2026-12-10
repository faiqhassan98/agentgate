-- Indexes for common per-actor query patterns.
-- All indexes are partial WHERE possible to stay narrow.

CREATE INDEX IF NOT EXISTS idx_audit_events_actor_type_created
  ON audit_events (actor_id, event_type, created_at);

CREATE INDEX IF NOT EXISTS idx_action_runs_actor_created
  ON action_runs (actor_id, created_at);
