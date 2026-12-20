-- ---------------------------------------------------------------------------
-- Migration 022: multi-approver quorum support for tier-3 actions
--
-- Changes:
--   1. Add quorum_threshold column to action_runs (immutable after insert).
--   2. Create quorum_votes table (one row per vote cast during quorum accumulation).
--   3. Add quorum_vote to audit_events.event_type CHECK constraint.
--   4. Extend chk_action_runs_update() trigger to make quorum_threshold immutable.
-- ---------------------------------------------------------------------------

-- 1. Add quorum_threshold column to action_runs.
--    DEFAULT 1 means all existing runs keep single-approver semantics.
ALTER TABLE action_runs
  ADD COLUMN IF NOT EXISTS quorum_threshold INTEGER NOT NULL DEFAULT 1
    CHECK (quorum_threshold >= 1);

-- 2. Create quorum_votes table.
--    Accumulates individual approver votes while a run is in pending_approval.
--    UNIQUE(action_run_id, approver_id) prevents double-voting at the DB level
--    even if the application-layer check is bypassed.
CREATE TABLE IF NOT EXISTS quorum_votes (
  id               UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  action_run_id    UUID        NOT NULL REFERENCES action_runs(id),
  approver_id      TEXT        NOT NULL,
  via              TEXT        CHECK (via IN ('ui', 'slack')),
  voted_at         TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  payload_hash     TEXT        NOT NULL,
  UNIQUE (action_run_id, approver_id)
);

CREATE INDEX IF NOT EXISTS idx_quorum_votes_run_id ON quorum_votes(action_run_id);

-- 3. Add quorum_vote to audit_events.event_type CHECK constraint.
ALTER TABLE audit_events
  DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;

ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type CHECK (event_type IN (
    'approval_hash_mismatch','approved','blocked','detail_viewed','escalated',
    'evidence_exported',
    'executed','executing','expired','failed','idempotency_mismatch',
    'idempotency_mismatch_capped','identity_committed','identity_created',
    'identity_disabled','identity_rotated','outcome_unknown','proposed',
    'quorum_vote',
    'receipt_write_failed','rejected'
  ));

-- 4. Extend chk_action_runs_update() to make quorum_threshold immutable after insert.
--    Only the immutable-columns block is modified; rule (c) (approved_by guard) is untouched.
CREATE OR REPLACE FUNCTION chk_action_runs_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- ---- Immutable columns: once written at INSERT they must never change ----
  IF NEW.payload_hash       IS DISTINCT FROM OLD.payload_hash
  OR NEW.tool_name          IS DISTINCT FROM OLD.tool_name
  OR NEW.actor_id           IS DISTINCT FROM OLD.actor_id
  OR NEW.idempotency_key    IS DISTINCT FROM OLD.idempotency_key
  OR NEW.catalog_version    IS DISTINCT FROM OLD.catalog_version
  OR NEW.correlation_id     IS DISTINCT FROM OLD.correlation_id
  OR NEW.created_at         IS DISTINCT FROM OLD.created_at
  OR NEW.ttl_expires_at     IS DISTINCT FROM OLD.ttl_expires_at
  OR NEW.action_class       IS DISTINCT FROM OLD.action_class
  OR NEW.risk_tier          IS DISTINCT FROM OLD.risk_tier
  OR NEW.quorum_threshold   IS DISTINCT FROM OLD.quorum_threshold
  THEN
    RAISE EXCEPTION
      'action_runs: immutable column modified on run %', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- payload_encrypted may only change to NULL (erasure on terminal transition) ----
  IF NEW.payload_encrypted IS NOT NULL
     AND NEW.payload_encrypted IS DISTINCT FROM OLD.payload_encrypted
  THEN
    RAISE EXCEPTION
      'action_runs: payload_encrypted may only be changed to NULL (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- approved_by: only changes in pending_approval → approved transition ----
  -- This prevents an attacker from pre-setting approved_by without a real approval.
  -- The message includes "no_self_approval" so the existing DB-level constraint
  -- test assertion continues to match (the trigger fires before the CHECK constraint).
  IF NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    IF NOT (OLD.current_state = 'pending_approval' AND NEW.current_state = 'approved') THEN
      RAISE EXCEPTION
        'action_runs: approved_by violates no_self_approval or immutability on run %', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- retention_delete_at: settable once, only in a terminal transition,
  --      and only to a future timestamp ----
  IF NEW.retention_delete_at IS DISTINCT FROM OLD.retention_delete_at THEN
    -- Already set: immutable
    IF OLD.retention_delete_at IS NOT NULL THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at is immutable once set (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Backdated value rejected (prevents shortening the retention window)
    IF NEW.retention_delete_at <= clock_timestamp() THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at must be in the future (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Must be part of a terminal state transition
    IF NEW.current_state IS NOT DISTINCT FROM OLD.current_state
       OR NEW.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
    THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at may only be set in a terminal state transition (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- State must follow the legal transition table ----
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
