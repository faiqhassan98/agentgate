-- 032 — size limits on what the database login can write.
--
-- Before this migration the gateway's login (agentgate_app) could insert an
-- audit event of any size (reproduced with 50 MB) and events can't be deleted,
-- so every batched read of events (the proposal check behind every list, the
-- run index, the audit log, verify-chain, evidence export) loaded it whole,
-- every time it was read. The same held for the run columns the login can
-- write: action_runs.catalog_version, payload_encrypted, payload_key_id,
-- result_key_id, execution_result, and quorum_votes.approver_id, payload_hash.
--
-- What changes:
--  - audit_events.byte_size, stored and computed by the database: the size in
--    bytes of the event's variable columns (payload_redacted and metadata as
--    text, hmac_key_id, actor_id, tool_name, event_type). The gateway reads
--    an event over the limit without those columns (src/db/sizeLimits.ts);
--    such an event is never verified, so it counts as junk.
--  - CHECK constraints, NOT VALID: new rows and updated rows must be within the
--    limits; rows already stored are kept as they are.
--    16 MiB per audit event: the largest event the gateway writes is about
--    3 MB (a 256 KiB payload of numbers, each redacted to a 23-byte token;
--    measured in test/sizeLimits.integration.test.ts).
--  - A report of the rows already over each limit (table, column, count; no
--    values), as NOTICE / WARNING lines in the migrate output.
--  - repair_oversized_run_columns(run, payload_key_id): for the database
--    owner, puts a run's oversized mutable columns back within the limits
--    (docs/operations.md, "Upgrading to migration 032").
--
-- Downtime: adding byte_size rewrites audit_events (ACCESS EXCLUSIVE lock for
-- the whole rewrite, and up to the table's size again in free disk space until
-- it commits). Stop every gateway instance first (docs/operations.md).

ALTER TABLE audit_events
  ADD COLUMN byte_size BIGINT GENERATED ALWAYS AS (
      octet_length(COALESCE(payload_redacted::text, ''))::bigint
    + octet_length(COALESCE(metadata::text, ''))::bigint
    + octet_length(COALESCE(hmac_key_id, ''))::bigint
    + octet_length(actor_id)::bigint
    + octet_length(tool_name)::bigint
    + octet_length(event_type)::bigint
  ) STORED;

ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_byte_size CHECK (byte_size <= 16777216) NOT VALID;

ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_catalog_version_size CHECK (octet_length(catalog_version) <= 128) NOT VALID;
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_key_id_size
  CHECK (octet_length(payload_key_id) <= 128 AND octet_length(result_key_id) <= 128) NOT VALID;
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_payload_size CHECK (octet_length(payload_encrypted) <= 4194304) NOT VALID;
ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_execution_result_size CHECK (octet_length(execution_result::text) <= 16777216) NOT VALID;

ALTER TABLE quorum_votes
  ADD CONSTRAINT chk_quorum_votes_size
  CHECK (octet_length(approver_id) <= 128 AND octet_length(payload_hash) <= 128) NOT VALID;

-- The rows already over a limit: counts only.
DO $$
DECLARE
  c record;
  n bigint;
BEGIN
  FOR c IN
    SELECT * FROM (VALUES
      ('audit_events', 'byte_size',        'byte_size',                       16777216::bigint),
      ('action_runs',  'catalog_version',   'octet_length(catalog_version)',   128),
      ('action_runs',  'payload_key_id',    'octet_length(payload_key_id)',    128),
      ('action_runs',  'result_key_id',     'octet_length(result_key_id)',     128),
      ('action_runs',  'payload_encrypted', 'octet_length(payload_encrypted)', 4194304),
      ('action_runs',  'execution_result',  'octet_length(execution_result::text)', 16777216),
      ('quorum_votes', 'approver_id',       'octet_length(approver_id)',       128),
      ('quorum_votes', 'payload_hash',      'octet_length(payload_hash)',      128)
    ) AS v(tbl, col, expr, lim)
  LOOP
    EXECUTE format('SELECT count(*) FROM public.%I WHERE %s > %s', c.tbl, c.expr, c.lim) INTO n;
    IF n > 0 THEN
      RAISE WARNING '%.%: % row(s) over the limit of % bytes (kept; see docs/operations.md, "Upgrading to migration 032")',
        c.tbl, c.col, n, c.lim;
    ELSE
      RAISE NOTICE '%.%: 0 row(s) over the limit of % bytes', c.tbl, c.col, c.lim;
    END IF;
  END LOOP;
END $$;

-- For the database owner only. A genuine run whose mutable columns the login made
-- oversized before this migration can't be updated (the new checks apply to every
-- update), so the gateway can't move it on. This puts them back within the limits,
-- in one update:
--   payload_key_id   -> p_payload_key_id (the payload key id that was active when
--                       the run was proposed; NULL means the gateway's active one)
--   result_key_id    -> NULL, with result_encrypted (the stored output is dropped)
--   execution_result -> NULL (the executed event keeps the result's hash)
-- Columns within the limits are left alone. Returns the columns changed.
-- catalog_version and payload_encrypted can't change after a run is inserted, so
-- a run with one of them oversized was not written by a gateway: remove it with
-- recover-runs.
CREATE OR REPLACE FUNCTION repair_oversized_run_columns(p_run uuid, p_payload_key_id text)
RETURNS text[]
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  r     public.action_runs%ROWTYPE;
  fixed text[] := '{}';
BEGIN
  IF octet_length(p_payload_key_id) > 128 THEN
    RAISE EXCEPTION 'repair_oversized_run_columns: payload key id over 128 bytes';
  END IF;
  SELECT * INTO r FROM public.action_runs WHERE id = p_run FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'repair_oversized_run_columns: no run %', p_run;
  END IF;
  IF octet_length(r.payload_key_id) > 128 THEN fixed := fixed || 'payload_key_id'::text; END IF;
  IF octet_length(r.result_key_id) > 128 THEN fixed := fixed || 'result_key_id'::text; END IF;
  IF octet_length(r.execution_result::text) > 16777216 THEN fixed := fixed || 'execution_result'::text; END IF;
  IF cardinality(fixed) = 0 THEN
    RETURN fixed;
  END IF;
  UPDATE public.action_runs
     SET payload_key_id   = CASE WHEN 'payload_key_id' = ANY(fixed) THEN p_payload_key_id ELSE payload_key_id END,
         result_key_id    = CASE WHEN 'result_key_id' = ANY(fixed) THEN NULL ELSE result_key_id END,
         result_encrypted = CASE WHEN 'result_key_id' = ANY(fixed) THEN NULL ELSE result_encrypted END,
         execution_result = CASE WHEN 'execution_result' = ANY(fixed) THEN NULL ELSE execution_result END
   WHERE id = p_run;
  RETURN fixed;
END;
$$;

REVOKE ALL ON FUNCTION repair_oversized_run_columns(uuid, text) FROM PUBLIC;
