-- 017 — identities table, immutability triggers, identity audit event types,
--        audit_events.action_run_id made nullable (for identity events only)

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. identities table
-- ---------------------------------------------------------------------------
CREATE TABLE identities (
  id              text NOT NULL
    CONSTRAINT pk_identities   PRIMARY KEY
    CONSTRAINT chk_id_chars    CHECK (id ~ '^[A-Za-z0-9._@:-]{1,128}$'),
  role            text NOT NULL
    CONSTRAINT chk_id_role     CHECK (role IN ('agent', 'approver')),
  token_hash      bytea NOT NULL
    CONSTRAINT chk_token_hash_len  CHECK (octet_length(token_hash) = 32),
  token_next_hash bytea
    CONSTRAINT chk_token_next_len  CHECK (token_next_hash IS NULL OR octet_length(token_next_hash) = 32)
    CONSTRAINT chk_token_next_diff CHECK (token_next_hash IS NULL OR token_next_hash <> token_hash),
  display_name    text,
  created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
  disabled_at     timestamptz
);

-- Index for fast lookup by token_hash (used on every authenticated request in db mode).
CREATE INDEX IF NOT EXISTS idx_identities_token_hash
  ON identities (token_hash);

-- Partial unique index on token_next_hash (excludes NULL — only one identity may own each hash).
CREATE UNIQUE INDEX IF NOT EXISTS uq_identities_token_next
  ON identities (token_next_hash)
  WHERE token_next_hash IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 2. Grants: app role gets SELECT only.
--    The manage-identity CLI uses DATABASE_ADMIN_URL (superuser), never DATABASE_URL.
-- ---------------------------------------------------------------------------
GRANT SELECT ON identities TO gateway_role;

-- ---------------------------------------------------------------------------
-- 3. BEFORE UPDATE trigger: enforce the allowed identity state machine.
--    Fires for superusers too (no SECURITY DEFINER escape).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_identity_update()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  -- Immutable fields
  IF NEW.id <> OLD.id THEN
    RAISE EXCEPTION 'identities.id is immutable' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.role <> OLD.role THEN
    RAISE EXCEPTION 'identities.role is immutable' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'identities.created_at is immutable' USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- token_hash may only change via a commit operation:
  --   NEW.token_hash = OLD.token_next_hash AND NEW.token_next_hash IS NULL
  IF NEW.token_hash <> OLD.token_hash THEN
    IF NOT (
      OLD.token_next_hash IS NOT NULL AND
      NEW.token_hash = OLD.token_next_hash AND
      NEW.token_next_hash IS NULL
    ) THEN
      RAISE EXCEPTION 'identities.token_hash can only change via commit (set to current token_next_hash)'
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- token_next_hash transitions:
  --   rotate: NULL -> value          (OK)
  --   commit clear: value -> NULL    (OK — handled together with token_hash above)
  --   rotate twice: value -> diff    (REJECTED)
  --   disable etc: value unchanged   (OK — only other fields change)
  IF OLD.token_next_hash IS NOT NULL AND NEW.token_next_hash IS NOT NULL
     AND NEW.token_next_hash IS DISTINCT FROM OLD.token_next_hash
  THEN
    RAISE EXCEPTION 'cannot rotate: an uncommitted next token already exists (commit first)'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- disabled_at: NULL -> value is allowed (disable).
  -- value -> NULL (re-enable) is REJECTED.
  IF OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL THEN
    RAISE EXCEPTION 'identities cannot be re-enabled once disabled'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_identity_update
  BEFORE UPDATE ON identities
  FOR EACH ROW EXECUTE FUNCTION chk_identity_update();

-- ---------------------------------------------------------------------------
-- 4. BEFORE DELETE trigger: no deletes ever.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_identity_delete()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'identities cannot be deleted'
    USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER trg_identity_nodelete
  BEFORE DELETE ON identities
  FOR EACH ROW EXECUTE FUNCTION chk_identity_delete();

-- ---------------------------------------------------------------------------
-- 5. audit_events.event_type: add identity event types.
--    Full list from migration 016 + new identity types.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_events_event_type;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_events_event_type
  CHECK (event_type IN (
    'proposed', 'executing', 'escalated', 'blocked',
    'approved', 'rejected', 'expired', 'executed', 'failed',
    'idempotency_mismatch', 'idempotency_mismatch_capped',
    'outcome_unknown', 'approval_hash_mismatch',
    'detail_viewed',
    'identity_created', 'identity_rotated', 'identity_committed', 'identity_disabled'
  ));

-- ---------------------------------------------------------------------------
-- 6. audit_events.action_run_id: make nullable for identity audit events.
--    A CHECK constraint enforces it stays non-null for all other event types.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_events ALTER COLUMN action_run_id DROP NOT NULL;
ALTER TABLE audit_events
  ADD CONSTRAINT chk_audit_run_id_null
  CHECK (
    action_run_id IS NOT NULL
    OR event_type IN (
      'identity_created', 'identity_rotated', 'identity_committed', 'identity_disabled'
    )
  );

COMMIT;
