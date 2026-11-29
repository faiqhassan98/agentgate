-- Tighten idempotency uniqueness to per-actor: the same agent may reuse a key
-- against themselves (idempotent retry) but two different actors may use the same
-- key string independently.
ALTER TABLE action_runs DROP CONSTRAINT action_runs_idempotency_key_key;
ALTER TABLE action_runs ADD CONSTRAINT action_runs_actor_idempotency_unique
  UNIQUE (actor_id, idempotency_key);
