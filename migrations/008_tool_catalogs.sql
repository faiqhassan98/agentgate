-- Append-only catalog log: one row per distinct catalog version.
-- Written at boot when the loaded catalog version is not yet stored.
-- gateway_role may INSERT and SELECT but never UPDATE, DELETE or TRUNCATE.
CREATE TABLE IF NOT EXISTS tool_catalogs (
  version    TEXT        PRIMARY KEY,
  content    JSONB       NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

GRANT SELECT, INSERT ON tool_catalogs TO gateway_role;
REVOKE UPDATE, DELETE ON tool_catalogs FROM gateway_role;

-- Belt-and-suspenders: a trigger that blocks any UPDATE or DELETE at the row level.
CREATE OR REPLACE FUNCTION tool_catalogs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'tool_catalogs is append-only — UPDATE/DELETE not permitted';
END;
$$;

DROP TRIGGER IF EXISTS trg_tool_catalogs_no_update ON tool_catalogs;
CREATE TRIGGER trg_tool_catalogs_no_update
  BEFORE UPDATE OR DELETE ON tool_catalogs
  FOR EACH ROW EXECUTE FUNCTION tool_catalogs_append_only();
