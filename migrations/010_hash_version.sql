-- Stamp each audit event with the hash algorithm version used to compute its
-- event_hash.  CURRENT_HASH_VERSION = 1 in application code.  verifyChain
-- dispatches on this value and fails closed on any unknown version, allowing
-- a future algorithm upgrade without ambiguity about how a row was hashed.
ALTER TABLE audit_events ADD COLUMN hash_version SMALLINT NOT NULL DEFAULT 1;
