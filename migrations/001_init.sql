-- agentgate v0.1 — initial schema
-- Run as the migration/admin role. The gateway connects as gateway_role.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_role') THEN
    CREATE ROLE gateway_role NOLOGIN;
  END IF;
END $$;

-- ---------------------------------------------------------------------------
-- Mutable run state
-- ---------------------------------------------------------------------------
CREATE TABLE action_runs (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  idempotency_key     VARCHAR(128) UNIQUE NOT NULL,
  correlation_id      VARCHAR(64)  UNIQUE NOT NULL,
  tool_name           VARCHAR(128) NOT NULL,
  action_class        VARCHAR(16)  NOT NULL CHECK (action_class IN ('read','write','destructive')),
  actor_id            VARCHAR(128) NOT NULL,          -- from auth token, never from body
  payload_hash        CHAR(64)     NOT NULL,          -- sha256 of canonical JSON
  payload_encrypted   BYTEA,                          -- exact payload to execute (Weekend 2)
  current_state       VARCHAR(32)  NOT NULL,
  risk_tier           INT          NOT NULL CHECK (risk_tier BETWEEN 1 AND 3),
  ttl_expires_at      TIMESTAMPTZ,
  approved_by         VARCHAR(128),
  created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  retention_delete_at TIMESTAMPTZ,
  CONSTRAINT no_self_approval CHECK (approved_by IS NULL OR approved_by <> actor_id)
);

-- Live approval queue only: rows are deleted in the same transaction that resolves them.
CREATE TABLE pending_approval (
  correlation_id  VARCHAR(64) PRIMARY KEY,
  action_run_id   UUID NOT NULL REFERENCES action_runs(id) ON DELETE CASCADE,
  payload_hash    CHAR(64) NOT NULL,
  payload_preview JSONB,
  ttl_expires_at  TIMESTAMPTZ NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE circuit_breaker (
  tool_name     VARCHAR(128) PRIMARY KEY,
  error_count   INT NOT NULL DEFAULT 0,
  last_error_at TIMESTAMPTZ,
  tripped       BOOLEAN NOT NULL DEFAULT FALSE,
  tripped_at    TIMESTAMPTZ,
  reset_at      TIMESTAMPTZ
);

CREATE TABLE rate_cap (
  actor_id     VARCHAR(128) NOT NULL,
  tool_name    VARCHAR(128) NOT NULL,
  window_start TIMESTAMPTZ  NOT NULL,
  action_count INT NOT NULL DEFAULT 0,
  PRIMARY KEY (actor_id, tool_name, window_start)
);

-- ---------------------------------------------------------------------------
-- Append-only, tamper-evident audit log
-- ---------------------------------------------------------------------------
CREATE TABLE audit_events (
  seq_no           BIGINT PRIMARY KEY,               -- assigned from audit_chain_head, not a sequence
  id               UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  action_run_id    UUID NOT NULL,                    -- no FK: audit outlives retention deletes
  event_type       VARCHAR(32)  NOT NULL,
  actor_id         VARCHAR(128) NOT NULL,
  tool_name        VARCHAR(128) NOT NULL,
  payload_hash     CHAR(64)     NOT NULL,
  payload_redacted JSONB,
  metadata         JSONB,
  prev_event_hash  CHAR(64)     NOT NULL,
  event_hash       CHAR(64)     NOT NULL,            -- HMAC-SHA256, key held outside DB
  created_at       TIMESTAMPTZ  NOT NULL
);

-- Single-row chain head. Locking this row serialises appends.
CREATE TABLE audit_chain_head (
  id         INT PRIMARY KEY CHECK (id = 1),
  seq_no     BIGINT   NOT NULL,
  event_hash CHAR(64) NOT NULL
);
INSERT INTO audit_chain_head (id, seq_no, event_hash)
VALUES (1, 0, repeat('0', 64));                      -- GENESIS_HASH

CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only — % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

CREATE TRIGGER audit_events_no_truncate
  BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_mutation();

-- ---------------------------------------------------------------------------
-- Privileges: least privilege for the gateway
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO gateway_role;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM gateway_role;
GRANT SELECT, INSERT          ON audit_events     TO gateway_role;
GRANT SELECT, UPDATE          ON audit_chain_head TO gateway_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON action_runs, pending_approval, circuit_breaker, rate_cap TO gateway_role;
