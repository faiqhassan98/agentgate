-- ---------------------------------------------------------------------------
-- Migration 013: DB-level security guards
-- ---------------------------------------------------------------------------
-- (1) Add new audit event types to the CHECK constraint.
-- (2) Backfill retention_delete_at for existing terminal runs before the
--     DELETE trigger is created, so pre-existing rows are purgeable.
-- (3) BEFORE DELETE trigger: only allow deleting terminal runs whose
--     retention window has closed.  outcome_unknown is never deletable.
-- (4) BEFORE UPDATE trigger: enforce immutable columns and legal
--     state-transition table.
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- 1. Event-type CHECK constraint: add approval_hash_mismatch and
--    idempotency_mismatch_capped
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type
  CHECK (event_type IN (
    'proposed', 'executing', 'escalated', 'blocked',
    'approved', 'rejected', 'expired', 'executed', 'failed',
    'idempotency_mismatch', 'idempotency_mismatch_capped',
    'outcome_unknown', 'approval_hash_mismatch'
  ));

-- ---------------------------------------------------------------------------
-- 2. Backfill retention_delete_at for existing terminal runs that have none
--    (pre-013 rows — use 30-day default from their last update timestamp).
-- ---------------------------------------------------------------------------
UPDATE action_runs
  SET retention_delete_at = updated_at + make_interval(days => 30)
  WHERE current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
    AND retention_delete_at IS NULL;

-- ---------------------------------------------------------------------------
-- 3. BEFORE DELETE trigger: enforce purge eligibility.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_action_runs_delete()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- outcome_unknown is NEVER deletable by any role.
  IF OLD.current_state = 'outcome_unknown' THEN
    RAISE EXCEPTION
      'action_runs: run % in state outcome_unknown may not be deleted',
      OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- Only the five fully-terminal states are eligible for deletion,
  -- and only once their retention window has closed.
  IF OLD.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
     OR OLD.retention_delete_at IS NULL
     OR OLD.retention_delete_at > clock_timestamp()
  THEN
    RAISE EXCEPTION
      'action_runs: illegal delete of run % in state % (retention_delete_at=%)',
      OLD.id, OLD.current_state, OLD.retention_delete_at
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trig_action_runs_delete ON action_runs;
CREATE TRIGGER trig_action_runs_delete
  BEFORE DELETE ON action_runs
  FOR EACH ROW EXECUTE FUNCTION chk_action_runs_delete();

-- ---------------------------------------------------------------------------
-- 4. BEFORE UPDATE trigger: immutable columns + legal state transitions.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_action_runs_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- Immutable columns: once written at INSERT they must never change.
  IF NEW.payload_hash       IS DISTINCT FROM OLD.payload_hash
  OR NEW.tool_name          IS DISTINCT FROM OLD.tool_name
  OR NEW.actor_id           IS DISTINCT FROM OLD.actor_id
  OR NEW.idempotency_key    IS DISTINCT FROM OLD.idempotency_key
  OR NEW.catalog_version    IS DISTINCT FROM OLD.catalog_version
  OR NEW.correlation_id     IS DISTINCT FROM OLD.correlation_id
  OR NEW.created_at         IS DISTINCT FROM OLD.created_at
  THEN
    RAISE EXCEPTION
      'action_runs: immutable column modified on run %', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- payload_encrypted may only change to NULL (erasure on terminal transition).
  -- It must never be changed to different bytes, and once NULL it stays NULL.
  IF NEW.payload_encrypted IS NOT NULL
     AND NEW.payload_encrypted IS DISTINCT FROM OLD.payload_encrypted
  THEN
    RAISE EXCEPTION
      'action_runs: payload_encrypted may only be changed to NULL (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- State must follow the legal transition table.  No transition is also fine
  -- (e.g. UPDATE that only changes ttl_expires_at or updated_at).
  IF NEW.current_state IS DISTINCT FROM OLD.current_state THEN
    -- outcome_unknown is special: pre-terminal but accepts late execution results.
    IF OLD.current_state = 'outcome_unknown' THEN
      IF NEW.current_state NOT IN ('executed', 'failed') THEN
        RAISE EXCEPTION
          'action_runs: illegal transition outcome_unknown -> % on run %',
          NEW.current_state, OLD.id
          USING ERRCODE = 'integrity_constraint_violation';
      END IF;
      RETURN NEW;
    END IF;

    -- Fully-terminal states: no transitions out at all.
    IF OLD.current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired') THEN
      RAISE EXCEPTION
        'action_runs: attempted transition from terminal state % on run %',
        OLD.current_state, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Legal transition table (must match machine.ts exactly).
    IF NOT (
      (OLD.current_state = 'proposed'          AND NEW.current_state IN ('pending_approval', 'executing', 'blocked'))
      OR (OLD.current_state = 'pending_approval' AND NEW.current_state IN ('approved', 'rejected', 'expired', 'failed'))
      OR (OLD.current_state = 'approved'         AND NEW.current_state IN ('executing', 'failed'))
      OR (OLD.current_state = 'executing'        AND NEW.current_state IN ('executed', 'failed', 'outcome_unknown'))
    ) THEN
      RAISE EXCEPTION
        'action_runs: illegal transition % -> % on run %',
        OLD.current_state, NEW.current_state, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trig_action_runs_update ON action_runs;
CREATE TRIGGER trig_action_runs_update
  BEFORE UPDATE ON action_runs
  FOR EACH ROW EXECUTE FUNCTION chk_action_runs_update();
