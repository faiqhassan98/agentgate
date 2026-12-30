-- 028 — keys the database login could choose or pre-occupy.
--
-- Threat model: the agentgate_app login, no keys. Every table that login can
-- INSERT into was swept for a database-generated or unique key it could choose
-- or take first (docs/operations.md, "Keys the login could pre-occupy"):
--
--  1. approval_receipts.id: the login could set it (OVERRIDING SYSTEM VALUE).
--     1001 rows with lower ids hid a genuine receipt (lookups stopped after
--     1000 rows), and rows at the ids the sequence would hand out next made
--     later genuine inserts fail on the primary key (decisions committed with
--     no receipt). Now:
--       - the login may INSERT only the columns the gateway writes (not id,
--         not created_at) and has no privilege on the id sequence;
--       - ids are renumbered 1..N in their old order and the sequence
--         continues at N+1, so no row left by an earlier attack sits on an id
--         the sequence will hand out (or at the top of the range);
--       - each receipt the gateway writes carries a slot tag, an HMAC (audit key
--         of the decision event) over the decision's seq_no and event hash. The
--         gateway looks a receipt up by (decision_seq_no, slot_tag), which is
--         unique: junk inserted before the genuine row can't know the tag, a copy
--         made afterwards can't reuse it, and repair can't add a second row;
--       - rows from before this migration have no tag. They are the rows with
--         id <= receipt_legacy_cutoff.last_untagged_id (fixed here) and are still
--         searched, all of them; untagged rows inserted later are never searched.
--  2. action_runs (actor_id, idempotency_key): the login could insert a row on
--     an agent's next key, and the gateway then refused that key for good. Rows
--     the gateway writes now carry idem_tag, an HMAC (REDACTION_HMAC_KEY) over
--     the actor and key; uniqueness is per (actor, key, tag). Existing rows are
--     tagged 'legacy' (no new row can be), and the tag can't be changed.
--  3. audit_events, one execution claim per run: a junk claim taken first made
--     the genuine claim fail. The gateway's claim carries claim_tag, an HMAC
--     (audit key of the run's proposed event) over the run id; the index is
--     unique per (run, claim tag), and the executor treats only claims that
--     verify as a replay (src/audit/proof.ts, proveExecution).
--  4. tool_catalogs.version: a forged copy stored first kept the genuine
--     catalog out. Uniqueness is now per (version, content); the login may
--     INSERT only version and content (not created_at), and the gateway
--     reports any other content stored under its version.
--
-- Also an index for reading a run's events by type (proofs read only the event
-- types they use; a run with many detail_viewed events is not loaded whole).

-- ---------------------------------------------------------------------------
-- 1. approval_receipts
-- ---------------------------------------------------------------------------

-- Renumber: 1..N in the old id order (ties by physical order), owner only.
ALTER TABLE approval_receipts DISABLE TRIGGER approval_receipts_no_mutate;
ALTER TABLE approval_receipts DROP CONSTRAINT approval_receipts_pkey;
ALTER TABLE approval_receipts ALTER COLUMN id DROP IDENTITY;
UPDATE approval_receipts r
   SET id = n.rn
  FROM (SELECT ctid AS c, row_number() OVER (ORDER BY id, ctid) AS rn FROM approval_receipts) n
 WHERE r.ctid = n.c;
ALTER TABLE approval_receipts ENABLE TRIGGER approval_receipts_no_mutate;

CREATE TABLE receipt_legacy_cutoff (
  id               INT    PRIMARY KEY CHECK (id = 1),
  -- Rows with id <= this have no slot tag (written before 028); they are the only untagged rows searched.
  last_untagged_id BIGINT NOT NULL CHECK (last_untagged_id >= 0)
);
GRANT SELECT ON receipt_legacy_cutoff TO gateway_role, agentgate_verifier;

DO $$
DECLARE
  n BIGINT;
BEGIN
  SELECT COALESCE(max(id), 0) INTO n FROM approval_receipts;
  EXECUTE format('ALTER TABLE approval_receipts ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (START WITH %s)', n + 1);
  INSERT INTO receipt_legacy_cutoff (id, last_untagged_id) VALUES (1, n);
END $$;
ALTER TABLE approval_receipts ADD CONSTRAINT approval_receipts_pkey PRIMARY KEY (id);
REVOKE ALL ON SEQUENCE approval_receipts_id_seq FROM PUBLIC, gateway_role, agentgate_app, agentgate_verifier;

ALTER TABLE approval_receipts
  ADD COLUMN slot_tag TEXT CHECK (slot_tag IS NULL OR slot_tag ~ '^[0-9a-f]{64}$');
-- One row per (decision, tag): the gateway's own receipt, and nothing can take its slot.
CREATE UNIQUE INDEX approval_receipts_slot ON approval_receipts (decision_seq_no, slot_tag);

-- Column grants only: the database chooses id and created_at.
REVOKE INSERT ON approval_receipts FROM agentgate_app, gateway_role;
GRANT INSERT (correlation_id, decision, receipt_json, signature, key_id, slot_tag) ON approval_receipts TO agentgate_app;

-- ---------------------------------------------------------------------------
-- 2. action_runs: idempotency keys per (actor, key, gateway tag)
-- ---------------------------------------------------------------------------
-- Existing rows get 'legacy' without firing the row triggers (a column default fills them).
ALTER TABLE action_runs ADD COLUMN idem_tag TEXT DEFAULT 'legacy';
ALTER TABLE action_runs ALTER COLUMN idem_tag DROP DEFAULT;
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_idem_tag CHECK (idem_tag IS NULL OR idem_tag = 'legacy' OR idem_tag ~ '^[0-9a-f]{64}$');
ALTER TABLE action_runs DROP CONSTRAINT action_runs_actor_idempotency_unique;
CREATE UNIQUE INDEX action_runs_idempotency ON action_runs (actor_id, idempotency_key, idem_tag);

CREATE OR REPLACE FUNCTION chk_action_runs_idem_tag()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' AND NEW.idem_tag = 'legacy' THEN
    RAISE EXCEPTION 'action_runs: idem_tag ''legacy'' is reserved for runs from before migration 028'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.idem_tag IS DISTINCT FROM OLD.idem_tag THEN
    RAISE EXCEPTION 'action_runs: immutable column modified on run %', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trig_action_runs_idem_tag
  BEFORE INSERT OR UPDATE ON action_runs
  FOR EACH ROW EXECUTE FUNCTION chk_action_runs_idem_tag();

-- ---------------------------------------------------------------------------
-- 3. audit_events: one execution claim per (run, gateway claim tag)
-- ---------------------------------------------------------------------------
DROP INDEX audit_events_one_execution_claim;
CREATE UNIQUE INDEX audit_events_one_execution_claim
  ON audit_events (action_run_id, (COALESCE(metadata->>'claim_tag', '')))
  WHERE event_type = 'execution_claimed';

-- A run's events of the types a proof reads, without the rest (detail_viewed, junk types).
CREATE INDEX audit_events_run_type_seq ON audit_events (action_run_id, event_type, seq_no);

-- ---------------------------------------------------------------------------
-- 4. tool_catalogs: one row per (version, content)
-- ---------------------------------------------------------------------------
ALTER TABLE tool_catalogs DROP CONSTRAINT tool_catalogs_pkey;
CREATE UNIQUE INDEX tool_catalogs_version_content ON tool_catalogs (version, md5(content::text));
REVOKE INSERT ON tool_catalogs FROM gateway_role, agentgate_app;
GRANT INSERT (version, content) ON tool_catalogs TO gateway_role;
