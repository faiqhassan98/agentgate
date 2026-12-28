-- Init script for the postgres-test service only (docker-compose.yml).
-- Marks agentgate_test as a throwaway database. Integration tests refuse to
-- reset any database without this exact comment (packages/gateway/test/helpers/testDb.ts).
-- Never run this against a database you want to keep.
COMMENT ON DATABASE agentgate_test IS 'pactra:disposable-test-database';
