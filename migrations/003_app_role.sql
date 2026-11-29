-- Create a login role that inherits gateway_role permissions.
-- NO password in this file — set the dev password via the docker-compose init script
-- and the production password via a secrets manager / ALTER ROLE outside of migrations.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgate_app') THEN
    CREATE ROLE agentgate_app LOGIN IN ROLE gateway_role;
  END IF;
END $$;
