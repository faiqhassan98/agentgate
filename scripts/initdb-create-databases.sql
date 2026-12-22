-- Runs once on a genuinely fresh Docker volume (docker-entrypoint-initdb.d).
-- Creates the development database alongside agentgate_test (created by POSTGRES_DB).
CREATE DATABASE agentgate;
