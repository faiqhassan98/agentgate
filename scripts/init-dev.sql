-- Docker local-dev init script.
-- Runs once when the postgres data directory is first initialised.
-- Sets the dev password for agentgate_app.
-- NEVER commit a production password here.

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_role') THEN
    CREATE ROLE gateway_role NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgate_app') THEN
    CREATE ROLE agentgate_app LOGIN IN ROLE gateway_role;
  END IF;
END $$;

ALTER ROLE agentgate_app PASSWORD 'dev-change-me-in-prod';
