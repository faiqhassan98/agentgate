-- 029 — audit key id registry, database-set run times, and indexes for
-- finding genuine runs among junk ones.
--
-- Threat model: the agentgate_app login, no keys.
--
--  1. audit_key_registry: the audit key ids that signed genuine events. Only
--     the database owner can write it (the gateway and the verifier may read
--     it). The gateway refuses to start if a registered id is missing from its
--     AUDIT_HMAC_KEYS, or if its active id isn't registered, so a key removed
--     from the ring by mistake can't turn genuine runs into "unknown" ones (a
--     second run for an idempotency key, or a run recover-runs would remove).
--     An event under an id that was never registered protects nothing.
--     Filled after this migration with register-audit-keys (ids only, from the
--     gateway's ring), not from audit_events: the login can append events
--     under any made-up id, and registering those would stop every gateway.
--  2. action_runs times: the database sets created_at (and updated_at) on
--     INSERT, whatever the row says, refuses a ttl_expires_at more than 7 days
--     ahead (TTL_DEFAULT_SECONDS' maximum, plus a minute), and refuses an
--     updated_at more than 2 seconds ahead. Before, the login could date junk
--     rows 1970 (first in the approval queue), 3000 (top of History, or over
--     an agent's per-10-minute run limit for good) and give them a 10-year TTL.
--  3. audit_events (actor_id, idempotency_key) for proposed events: the gateway
--     finds an agent's earlier run under a key from its verified 'proposed'
--     event (not from a tag under a key that could change).
--  4. action_runs (current_state, created_at, id), (current_state, updated_at,
--     id) and (current_state, id): the run lists, the executor and the sweeper
--     walk a state's rows in order, in chunks, checking each run's proposal
--     once (src/audit/proposals.ts), so junk rows cost an index row, not a write.
--
-- Apply with every gateway instance stopped, then run register-audit-keys as
-- the database owner (docs/operations.md, "Upgrading to migration 029").

-- ---------------------------------------------------------------------------
-- 1. Audit key id registry
-- ---------------------------------------------------------------------------
CREATE TABLE audit_key_registry (
  key_id        TEXT PRIMARY KEY CHECK (key_id ~ '^[A-Za-z0-9_-]{1,32}$'),
  registered_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON audit_key_registry FROM PUBLIC;
GRANT SELECT ON audit_key_registry TO gateway_role, agentgate_verifier;

-- ---------------------------------------------------------------------------
-- 2. Database-set run times
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_action_runs_times()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := clock_timestamp();
    NEW.updated_at := NEW.created_at;
    IF NEW.ttl_expires_at > NEW.created_at + interval '7 days 1 minute' THEN
      RAISE EXCEPTION 'action_runs: ttl_expires_at may be at most 7 days ahead (run %)', NEW.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  ELSIF NEW.updated_at IS DISTINCT FROM OLD.updated_at
        AND NEW.updated_at > clock_timestamp() + interval '2 seconds' THEN
    RAISE EXCEPTION 'action_runs: updated_at may not be ahead of the database clock (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trig_action_runs_times
  BEFORE INSERT OR UPDATE ON action_runs
  FOR EACH ROW EXECUTE FUNCTION chk_action_runs_times();

-- ---------------------------------------------------------------------------
-- 3 + 4. Indexes
-- ---------------------------------------------------------------------------
CREATE INDEX audit_events_proposed_idem
  ON audit_events (actor_id, (metadata->>'idempotency_key'), seq_no)
  WHERE event_type = 'proposed';

CREATE INDEX action_runs_state_created ON action_runs (current_state, created_at, id);
CREATE INDEX action_runs_state_updated ON action_runs (current_state, updated_at, id);
CREATE INDEX action_runs_state_id ON action_runs (current_state, id);
