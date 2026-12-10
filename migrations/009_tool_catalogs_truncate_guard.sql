-- Block TRUNCATE on tool_catalogs, matching the audit_events protection.
-- Uses STATEMENT-level triggers so they fire even when no rows match.
-- Even a superuser is reminded that this table is append-only.
CREATE OR REPLACE FUNCTION tool_catalogs_no_mutate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'tool_catalogs is append-only — % not permitted', TG_OP;
END;
$$;

-- Replace the row-level UPDATE/DELETE trigger from migration 008 with
-- statement-level ones that fire even on empty-table or WHERE-false queries.
DROP TRIGGER IF EXISTS trg_tool_catalogs_no_update ON tool_catalogs;
DROP TRIGGER IF EXISTS trg_tool_catalogs_no_truncate ON tool_catalogs;

CREATE TRIGGER trg_tool_catalogs_no_update
  BEFORE UPDATE OR DELETE ON tool_catalogs
  FOR EACH STATEMENT EXECUTE FUNCTION tool_catalogs_no_mutate();

CREATE TRIGGER trg_tool_catalogs_no_truncate
  BEFORE TRUNCATE ON tool_catalogs
  FOR EACH STATEMENT EXECUTE FUNCTION tool_catalogs_no_mutate();
