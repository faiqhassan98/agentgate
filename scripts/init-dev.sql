-- Development-only login users. NEVER reference in migrations.
-- Run manually: psql -f scripts/init-dev.sql (after migrations have run).

-- Login for agentgate_verifier (read-only verify-chain role).
-- Password is dev-only; production systems must use a secrets manager.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verifier_dev') THEN
    CREATE USER verifier_dev WITH PASSWORD 'verifier_dev_password' IN ROLE agentgate_verifier;
  END IF;
END $$;
