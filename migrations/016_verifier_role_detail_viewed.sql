-- 016 — agentgate_verifier role + detail_viewed audit event type

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. agentgate_verifier role (read-only, used by verify-chain CLI)
--    Column-level grant on action_runs excludes payload_encrypted and payload_key_id.
-- ---------------------------------------------------------------------------
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgate_verifier') THEN
    CREATE ROLE agentgate_verifier NOLOGIN;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO agentgate_verifier;
GRANT SELECT ON audit_events     TO agentgate_verifier;
GRANT SELECT ON audit_chain_head TO agentgate_verifier;
GRANT SELECT (
  id, tool_name, actor_id, current_state,
  created_at, updated_at, ttl_expires_at,
  correlation_id, catalog_version, approved_by
) ON action_runs TO agentgate_verifier;

-- ---------------------------------------------------------------------------
-- 2. audit_events.event_type: add detail_viewed
--    Full list carried forward from migration 013.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type
  CHECK (event_type IN (
    'proposed', 'executing', 'escalated', 'blocked',
    'approved', 'rejected', 'expired', 'executed', 'failed',
    'idempotency_mismatch', 'idempotency_mismatch_capped',
    'outcome_unknown', 'approval_hash_mismatch',
    'detail_viewed'
  ));

COMMIT;
