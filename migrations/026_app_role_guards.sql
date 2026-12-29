-- 026 — guards against the gateway's own database login (agentgate_app).
--
-- Threat model: an attacker holds the agentgate_app login but none of the
-- keys (audit HMAC, payload, receipt signing). Before this migration that role
-- could, among other things:
--   * delete a run (after setting retention_delete_at = now + 1 second) and
--     insert a new row with the same id and another correlation_id, so receipt
--     repair signed a second receipt for the same audit event;
--   * insert a run in any state (e.g. 'approved' or 'executing').
-- The executor and repair now prove every run from the HMAC-verified audit
-- chain (src/audit/proof.ts). This migration adds the database half:
--
--  1. audit_binding_cutoff: the chain head when this migration ran. Events
--     after it carry the run's correlation_id in their HMAC'd metadata; events
--     at or before it are "legacy" and never authorise an execution.
--  2. New event types: execution_claimed (one per run, unique index) and
--     circuit_tripped (no run).
--  3. Every new run event must carry metadata.correlation_id (NOT VALID: old
--     rows are left as they are).
--  4. Retention floor: retention_policy.min_days (default 30). terminal_at is
--     set by the trigger when a run reaches a terminal state; retention_delete_at
--     can't be earlier than terminal_at + min_days, and a run can't be deleted
--     before then either.
--  5. INSERT guard on action_runs: a new row is a fresh proposal ('proposed',
--     no decision or execution columns), its id has never been used by any
--     audit event, and its correlation_id has never been used by a receipt or a
--     bound event. A deleted run can't come back.
--  6. execution_claimed_at and result_expires_at can be set once.
--  7. approval_receipts: at most one receipt per decision event
--     (decision_seq_no, unique), and a new receipt must name an existing
--     decision event of the same type, hash and correlation_id. Aborts if
--     existing receipts already share a decision event: resolve them first
--     (docs/operations.md, "Upgrading to migration 026").
--  8. No role can create objects in the public schema or temporary tables
--     (a temporary table named audit_events would otherwise shadow the real
--     one inside an unqualified trigger query). All functions here use
--     schema-qualified names and a pinned search_path anyway.
--  9. Poison values. No row the app role writes may carry a value a reader
--     can't handle or a time it could lend to genuine events:
--       audit_events: created_at finite and at most 2 seconds ahead of the
--         database clock; seq_no within 1 .. 2^53 - 1 (JavaScript's exact
--         integers; NOT VALID, old rows stay); metadata and payload_redacted
--         nest fewer than 32 levels (the gateway writes at most 20) and hold
--         no number outside the double range (1e400 would read as Infinity);
--       audit_chain_head: seq_no within 0 .. 2^53 - 1;
--       quorum_votes: voted_at finite and not ahead of the database clock;
--       action_runs: every timestamp finite;
--       identities: created_at / disabled_at finite (NOT VALID).
--     Readers still cope with rows stored before this (src/audit/chain.ts).
-- 10. Append discipline. The database accepts an audit_events row only at
--     head + 1 with prev_event_hash equal to the head hash, and moves the head
--     to it in the same statement (AFTER ROW trigger, SECURITY DEFINER). No
--     role but the owner can write audit_chain_head; the writer locks it with
--     audit_lock_head(). Before, one row stored past the head made every later
--     append fail on the primary key, for good. Aborts if the head does not
--     name the last stored event (docs/operations.md, "Upgrading to migration
--     026"). A junk row appended at head + 1 is never verified (no key), so
--     readers alert on it and skip it, and later events chain onto it.
--
-- Stop EVERY gateway instance before applying it: older gateway code writes
-- run events without correlation_id, which the new constraint rejects.

-- ---------------------------------------------------------------------------
-- 1. Correlation binding cutoff
-- ---------------------------------------------------------------------------
CREATE TABLE audit_binding_cutoff (
  id         INT         PRIMARY KEY CHECK (id = 1),
  seq_no     BIGINT      NOT NULL CHECK (seq_no >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO audit_binding_cutoff (id, seq_no) SELECT 1, seq_no FROM audit_chain_head WHERE id = 1;
GRANT SELECT ON audit_binding_cutoff TO gateway_role, agentgate_verifier;

-- ---------------------------------------------------------------------------
-- 2. Event types
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type CHECK (event_type IN (
    'approval_hash_mismatch','approved','blocked','circuit_tripped','detail_viewed','escalated',
    'evidence_exported',
    'executed','execution_claimed','executing','expired','failed','idempotency_mismatch',
    'idempotency_mismatch_capped','identity_committed','identity_created',
    'identity_disabled','identity_rotated','outcome_unknown','proposed',
    'quorum_vote',
    'receipt_write_failed','rejected'
  ));

ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_run_id_null;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_run_id_null
  CHECK (
    action_run_id IS NOT NULL
    OR event_type IN (
      'identity_created', 'identity_rotated', 'identity_committed', 'identity_disabled',
      'circuit_tripped'
    )
  );

-- One execution claim per run, ever (a replayed claim can't be recorded).
CREATE UNIQUE INDEX audit_events_one_execution_claim
  ON audit_events (action_run_id) WHERE event_type = 'execution_claimed';

-- ---------------------------------------------------------------------------
-- 3. Run events carry correlation_id (new rows only)
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_run_correlation
  CHECK (action_run_id IS NULL OR COALESCE(jsonb_typeof(metadata->'correlation_id') = 'string', false))
  NOT VALID;

CREATE INDEX audit_events_correlation_idx
  ON audit_events ((metadata->>'correlation_id'))
  WHERE metadata ? 'correlation_id';

-- ---------------------------------------------------------------------------
-- 4. Retention floor
-- ---------------------------------------------------------------------------
CREATE TABLE retention_policy (
  id       INT PRIMARY KEY CHECK (id = 1),
  min_days INT NOT NULL CHECK (min_days BETWEEN 1 AND 3650)
);
INSERT INTO retention_policy (id, min_days) VALUES (1, 30);
GRANT SELECT ON retention_policy TO gateway_role, agentgate_verifier;

ALTER TABLE action_runs ADD COLUMN terminal_at TIMESTAMPTZ NULL;
-- Existing terminal runs: the last update is when they became terminal (they can't change after).
UPDATE action_runs SET terminal_at = updated_at
 WHERE current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired');

CREATE OR REPLACE FUNCTION chk_action_runs_delete()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  floor_days INT;
BEGIN
  IF OLD.current_state = 'outcome_unknown' THEN
    RAISE EXCEPTION
      'action_runs: run % in state outcome_unknown may not be deleted', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  SELECT min_days INTO floor_days FROM public.retention_policy WHERE id = 1;
  IF floor_days IS NULL THEN
    RAISE EXCEPTION 'action_runs: retention_policy is missing; no run may be deleted'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF OLD.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
     OR OLD.retention_delete_at IS NULL
     OR OLD.retention_delete_at > clock_timestamp()
     OR OLD.terminal_at IS NULL
     OR OLD.terminal_at + make_interval(days => floor_days) > clock_timestamp()
  THEN
    RAISE EXCEPTION
      'action_runs: illegal delete of run % in state % (retention_delete_at=%, terminal_at=%, minimum retention % days)',
      OLD.id, OLD.current_state, OLD.retention_delete_at, OLD.terminal_at, floor_days
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN OLD;
END;
$$;

-- ---------------------------------------------------------------------------
-- 4 + 6. UPDATE trigger: everything from 022, plus terminal_at, the retention
--        floor, and set-once execution_claimed_at / result_expires_at.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_action_runs_update()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  floor_days INT;
BEGIN
  -- ---- Immutable columns: once written at INSERT they must never change ----
  IF NEW.id                 IS DISTINCT FROM OLD.id
  OR NEW.payload_hash       IS DISTINCT FROM OLD.payload_hash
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
  IF NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    IF NOT (OLD.current_state = 'pending_approval' AND NEW.current_state = 'approved') THEN
      RAISE EXCEPTION
        'action_runs: approved_by violates no_self_approval or immutability on run %', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- terminal_at: set here, by the database, when the run becomes terminal ----
  IF NEW.current_state IS DISTINCT FROM OLD.current_state
     AND NEW.current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
  THEN
    NEW.terminal_at := clock_timestamp();
  ELSIF NEW.terminal_at IS DISTINCT FROM OLD.terminal_at THEN
    RAISE EXCEPTION
      'action_runs: terminal_at is set by the database and is immutable (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- retention_delete_at: set once, in a terminal transition, not before the floor ----
  IF NEW.retention_delete_at IS DISTINCT FROM OLD.retention_delete_at THEN
    IF OLD.retention_delete_at IS NOT NULL THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at is immutable once set (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF NEW.current_state IS NOT DISTINCT FROM OLD.current_state
       OR NEW.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
    THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at may only be set in a terminal state transition (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    SELECT min_days INTO floor_days FROM public.retention_policy WHERE id = 1;
    -- One minute of slack: the gateway computes its value a moment before this trigger runs.
    IF floor_days IS NULL
       OR NEW.retention_delete_at IS NULL
       OR NEW.retention_delete_at < NEW.terminal_at + make_interval(days => floor_days) - interval '1 minute'
    THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at is before the minimum retention of % days (run %)', floor_days, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- execution_claimed_at: set once, on an executing run (a claim can't be undone) ----
  IF NEW.execution_claimed_at IS DISTINCT FROM OLD.execution_claimed_at THEN
    IF OLD.execution_claimed_at IS NOT NULL
       OR NEW.execution_claimed_at IS NULL
       OR NEW.current_state <> 'executing'
    THEN
      RAISE EXCEPTION
        'action_runs: execution_claimed_at can be set once, while executing (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- result_expires_at: set once ----
  IF NEW.result_expires_at IS DISTINCT FROM OLD.result_expires_at
     AND OLD.result_expires_at IS NOT NULL
  THEN
    RAISE EXCEPTION
      'action_runs: result_expires_at is immutable once set (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- State must follow the legal transition table (must match machine.ts exactly) ----
  IF NEW.current_state IS DISTINCT FROM OLD.current_state THEN
    IF OLD.current_state = 'outcome_unknown' THEN
      IF NEW.current_state NOT IN ('executed', 'failed') THEN
        RAISE EXCEPTION
          'action_runs: illegal transition outcome_unknown -> % on run %',
          NEW.current_state, OLD.id
          USING ERRCODE = 'integrity_constraint_violation';
      END IF;
      RETURN NEW;
    END IF;

    IF OLD.current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired') THEN
      RAISE EXCEPTION
        'action_runs: attempted transition from terminal state % on run %',
        OLD.current_state, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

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

-- ---------------------------------------------------------------------------
-- 5. INSERT guard: a new run is a fresh proposal with a never-used id
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_action_runs_insert()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NEW.current_state IS DISTINCT FROM 'proposed'
     OR NEW.approved_by          IS NOT NULL
     OR NEW.retention_delete_at  IS NOT NULL
     OR NEW.terminal_at          IS NOT NULL
     OR NEW.execution_claimed_at IS NOT NULL
     OR NEW.execution_result     IS NOT NULL
     OR NEW.result_encrypted     IS NOT NULL
     OR NEW.result_key_id        IS NOT NULL
     OR NEW.result_expires_at    IS NOT NULL
     OR NEW.result_too_large     IS DISTINCT FROM false
     OR NEW.failure_status       IS NOT NULL
     OR NEW.failure_message      IS NOT NULL
  THEN
    RAISE EXCEPTION
      'action_runs: a new run must be inserted as a fresh proposal (state proposed, no decision or execution columns)'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF EXISTS (SELECT 1 FROM public.audit_events WHERE action_run_id = NEW.id) THEN
    RAISE EXCEPTION
      'action_runs: run id % already has audit events; a deleted run cannot be re-created', NEW.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF EXISTS (SELECT 1 FROM public.approval_receipts WHERE correlation_id = NEW.correlation_id)
     OR EXISTS (SELECT 1 FROM public.audit_events
                 WHERE metadata ? 'correlation_id' AND metadata->>'correlation_id' = NEW.correlation_id)
  THEN
    RAISE EXCEPTION
      'action_runs: correlation_id was already used by another run'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trig_action_runs_insert
  BEFORE INSERT ON action_runs
  FOR EACH ROW EXECUTE FUNCTION chk_action_runs_insert();

-- ---------------------------------------------------------------------------
-- 7. One receipt per decision event
-- ---------------------------------------------------------------------------
ALTER TABLE approval_receipts
  ADD COLUMN decision_seq_no BIGINT GENERATED ALWAYS AS (
    CASE WHEN jsonb_typeof(receipt_json->'audit_seq_no') = 'number'
              AND (receipt_json->>'audit_seq_no') ~ '^[0-9]{1,18}$'
         THEN (receipt_json->>'audit_seq_no')::bigint
    END
  ) STORED;

DO $$
DECLARE
  dup BIGINT;
  n   INT;
BEGIN
  SELECT decision_seq_no, count(*) INTO dup, n
    FROM approval_receipts
   WHERE decision_seq_no IS NOT NULL
   GROUP BY decision_seq_no
  HAVING count(*) > 1
   LIMIT 1;
  IF dup IS NOT NULL THEN
    RAISE EXCEPTION
      'migration 026: % receipts name audit event #%; at most one receipt per decision is allowed. Resolve them first (docs/operations.md, "Upgrading to migration 026").',
      n, dup;
  END IF;
END $$;

CREATE UNIQUE INDEX approval_receipts_one_per_decision ON approval_receipts (decision_seq_no);

CREATE OR REPLACE FUNCTION chk_approval_receipts_insert()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  e   public.audit_events%ROWTYPE;
  seq BIGINT;
BEGIN
  -- Same expression as the generated column (generated columns are computed after BEFORE triggers).
  seq := CASE WHEN jsonb_typeof(NEW.receipt_json->'audit_seq_no') = 'number'
                   AND (NEW.receipt_json->>'audit_seq_no') ~ '^[0-9]{1,18}$'
              THEN (NEW.receipt_json->>'audit_seq_no')::bigint
         END;
  IF seq IS NULL THEN
    RAISE EXCEPTION 'approval_receipts: the receipt names no decision event (audit_seq_no)'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.receipt_json->>'correlation_id' IS DISTINCT FROM NEW.correlation_id
     OR NEW.receipt_json->>'decision'    IS DISTINCT FROM NEW.decision
     OR NEW.receipt_json->>'key_id'      IS DISTINCT FROM NEW.key_id
  THEN
    RAISE EXCEPTION 'approval_receipts: the row and its receipt_json disagree'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  SELECT * INTO e FROM public.audit_events WHERE seq_no = seq;
  IF NOT FOUND
     OR e.event_type <> NEW.decision
     OR e.event_hash <> NEW.receipt_json->>'audit_event_hash'
  THEN
    RAISE EXCEPTION 'approval_receipts: audit event #% is not this decision', seq
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF e.metadata ? 'correlation_id' THEN
    IF e.metadata->>'correlation_id' IS DISTINCT FROM NEW.correlation_id THEN
      RAISE EXCEPTION 'approval_receipts: audit event #% is for another correlation_id', seq
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  ELSIF NOT EXISTS (SELECT 1 FROM public.action_runs
                     WHERE id = e.action_run_id AND correlation_id = NEW.correlation_id) THEN
    RAISE EXCEPTION 'approval_receipts: audit event #% is for another run', seq
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER approval_receipts_insert_check
  BEFORE INSERT ON approval_receipts
  FOR EACH ROW EXECUTE FUNCTION chk_approval_receipts_insert();

-- ---------------------------------------------------------------------------
-- 9. Poison values
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_seq_range CHECK (seq_no BETWEEN 1 AND 9007199254740991) NOT VALID;
ALTER TABLE audit_chain_head
  ADD CONSTRAINT chk_audit_chain_head_seq_range CHECK (seq_no BETWEEN 0 AND 9007199254740991);

-- True if a jsonb value is safe for every reader: fewer than 32 levels of
-- nesting, and no number a double can't hold. A value too deep even to walk
-- raises "stack depth limit exceeded", which refuses the row as well.
CREATE OR REPLACE FUNCTION audit_jsonb_ok(v jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT v IS NULL OR NOT (
    jsonb_path_exists(v, 'strict $.**{32 to last}')
    OR jsonb_path_exists(v, 'strict $.** ? (@.type() == "number" && (@ > 1.7976931348623157e308 || @ < -1.7976931348623157e308))')
  )
$$;

CREATE OR REPLACE FUNCTION chk_audit_events_insert()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  -- The writer stamps DB time, or a verified previous event's time at most 1 s ahead.
  IF NOT COALESCE(isfinite(NEW.created_at), false)
     OR NEW.created_at > clock_timestamp() + interval '2 seconds'
  THEN
    RAISE EXCEPTION 'audit_events: created_at must be a finite time, at most 2 seconds ahead of the database clock'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NOT public.audit_jsonb_ok(NEW.metadata) OR NOT public.audit_jsonb_ok(NEW.payload_redacted) THEN
    RAISE EXCEPTION 'audit_events: metadata and payload_redacted must nest fewer than 32 levels and hold only finite numbers'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER audit_events_insert_check
  BEFORE INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION chk_audit_events_insert();

CREATE OR REPLACE FUNCTION chk_quorum_votes_insert()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NOT COALESCE(isfinite(NEW.voted_at), false) OR NEW.voted_at > clock_timestamp() + interval '2 seconds' THEN
    RAISE EXCEPTION 'quorum_votes: voted_at must be a finite time, not ahead of the database clock'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER quorum_votes_insert_check
  BEFORE INSERT ON quorum_votes
  FOR EACH ROW EXECUTE FUNCTION chk_quorum_votes_insert();

CREATE OR REPLACE FUNCTION chk_action_runs_finite_times()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NOT (COALESCE(isfinite(NEW.created_at), true)
      AND COALESCE(isfinite(NEW.updated_at), true)
      AND COALESCE(isfinite(NEW.ttl_expires_at), true)
      AND COALESCE(isfinite(NEW.retention_delete_at), true)
      AND COALESCE(isfinite(NEW.terminal_at), true)
      AND COALESCE(isfinite(NEW.execution_claimed_at), true)
      AND COALESCE(isfinite(NEW.result_expires_at), true))
  THEN
    RAISE EXCEPTION 'action_runs: every timestamp must be finite (run %)', NEW.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trig_action_runs_finite_times
  BEFORE INSERT OR UPDATE ON action_runs
  FOR EACH ROW EXECUTE FUNCTION chk_action_runs_finite_times();

ALTER TABLE identities
  ADD CONSTRAINT chk_identities_finite
  CHECK (isfinite(created_at) AND (disabled_at IS NULL OR isfinite(disabled_at)))
  NOT VALID;

-- ---------------------------------------------------------------------------
-- 10. Append discipline: the database keeps audit_events and the head in step
-- ---------------------------------------------------------------------------
-- The head must name the last stored event (or the genesis value with no
-- events). Otherwise the next append would collide with a stored row, or leave
-- a gap. Resolve it first (docs/operations.md, "Upgrading to migration 026").
DO $$
DECLARE
  h_seq  bigint;
  h_hash text;
  e_seq  bigint;
  e_hash text;
BEGIN
  SELECT seq_no, event_hash INTO h_seq, h_hash FROM public.audit_chain_head WHERE id = 1;
  SELECT seq_no, event_hash INTO e_seq, e_hash FROM public.audit_events ORDER BY seq_no DESC LIMIT 1;
  IF h_seq IS NULL THEN
    RAISE EXCEPTION 'migration 026: audit_chain_head row is missing';
  END IF;
  IF (e_seq IS NULL AND h_seq <> 0)
     OR (e_seq IS NOT NULL AND (e_seq <> h_seq OR e_hash <> h_hash)) THEN
    RAISE EXCEPTION 'migration 026: audit_chain_head (seq_no %) does not name the last audit event (seq_no %). See docs/operations.md, "Upgrading to migration 026".',
      h_seq, COALESCE(e_seq, 0);
  END IF;
END $$;

-- Only the database moves the head: the trigger below, as each row is stored.
REVOKE UPDATE, INSERT, DELETE, TRUNCATE ON audit_chain_head FROM gateway_role, agentgate_app, PUBLIC;

-- The writer's lock. Row locks need UPDATE rights, which the app role no longer
-- has, so the lock is taken here. It returns the head and changes nothing; the
-- lock is held until the caller's transaction ends.
CREATE FUNCTION audit_lock_head()
RETURNS TABLE (seq_no bigint, event_hash char(64))
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT h.seq_no, h.event_hash FROM public.audit_chain_head h WHERE h.id = 1 FOR UPDATE
$$;
REVOKE ALL ON FUNCTION audit_lock_head() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_lock_head() TO gateway_role;

-- One function, two triggers:
--  * BEFORE INSERT, per statement: locks the head before any row is stored, so
--    an INSERT queues behind the writer holding the head (a statement that
--    stored its row first and then waited for the head could deadlock with a
--    writer waiting on that row's key).
--  * AFTER INSERT, per row: accepts the stored row only at head + 1 with
--    prev_event_hash = the head hash, and moves the head to it. It runs for
--    rows actually stored (a row INSERT ... ON CONFLICT DO NOTHING skips never
--    moves the head), in the order they were stored, so a multi-row INSERT
--    chains row by row. A refusal aborts the whole statement, rows and head
--    moves together.
-- It takes no arguments, can't be called directly (trigger function), and only
-- ever sets the head to the row just stored.
CREATE FUNCTION audit_events_append()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  h_seq  bigint;
  h_hash text;
BEGIN
  SELECT h.seq_no, h.event_hash INTO h_seq, h_hash
    FROM public.audit_chain_head h WHERE h.id = 1 FOR UPDATE;
  IF h_seq IS NULL THEN
    RAISE EXCEPTION 'audit_events: append refused: audit_chain_head row is missing'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF TG_LEVEL = 'STATEMENT' THEN
    RETURN NULL;
  END IF;
  IF NEW.seq_no IS DISTINCT FROM h_seq + 1 OR NEW.prev_event_hash IS DISTINCT FROM h_hash THEN
    RAISE EXCEPTION 'audit_events: append only at the chain head + 1 (seq_no %), with prev_event_hash equal to the head hash', h_seq + 1
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  UPDATE public.audit_chain_head SET seq_no = NEW.seq_no, event_hash = NEW.event_hash WHERE id = 1;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION audit_events_append() FROM PUBLIC;

CREATE TRIGGER audit_events_append_lock
  BEFORE INSERT ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append();
CREATE TRIGGER audit_events_append
  AFTER INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_append();

-- ---------------------------------------------------------------------------
-- 8. No object creation by the gateway's roles
-- ---------------------------------------------------------------------------
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
DO $$ BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;

-- Pin search_path on every function in the schema (the older trigger functions too).
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p
            WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'
              AND p.prolang = (SELECT oid FROM pg_language WHERE lanname = 'plpgsql')
              AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e')
  LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', f);
  END LOOP;
END $$;
