-- 018 — Enforce uniqueness across token_hash columns:
--   * UNIQUE on token_hash (each active hash belongs to exactly one identity).
--   * BEFORE INSERT/UPDATE trigger: token_next_hash of one identity must not equal
--     any token_hash or token_next_hash of any other identity.
--   This closes the ambiguous-identity window the LIMIT 2 query was designed to detect.

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. UNIQUE constraint on token_hash.
-- ---------------------------------------------------------------------------
ALTER TABLE identities
  ADD CONSTRAINT uq_identities_token_hash UNIQUE (token_hash);

-- ---------------------------------------------------------------------------
-- 2. Cross-column uniqueness trigger:
--    NEW.token_next_hash must not equal any existing token_hash or token_next_hash
--    on a different identity.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION chk_identity_hash_xref()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  -- Only run the cross-column check when token_next_hash is being set.
  IF NEW.token_next_hash IS NULL THEN
    RETURN NEW;
  END IF;

  -- The check on other identities: does any other identity already own this hash?
  IF EXISTS (
    SELECT 1 FROM identities
     WHERE id <> NEW.id
       AND (token_hash = NEW.token_next_hash OR token_next_hash = NEW.token_next_hash)
  ) THEN
    RAISE EXCEPTION
      'token_next_hash conflicts with an existing token_hash or token_next_hash on another identity'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_identity_hash_xref
  BEFORE INSERT OR UPDATE ON identities
  FOR EACH ROW EXECUTE FUNCTION chk_identity_hash_xref();

COMMIT;
