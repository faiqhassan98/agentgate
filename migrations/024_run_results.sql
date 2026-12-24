-- 024 — encrypted tool output for the owning agent, and sanitized failure details.
--
-- Grants: none added. gateway_role already holds table-level SELECT/INSERT/UPDATE/DELETE on
-- action_runs (001), which covers these columns. agentgate_verifier holds a column-level
-- SELECT list (016), so it cannot read any of these columns — intentionally not granted.

BEGIN;

ALTER TABLE action_runs
  -- AES-256-GCM ciphertext of the raw connector output ([12-byte IV][body][16-byte tag]).
  ADD COLUMN result_encrypted  BYTEA        NULL,
  ADD COLUMN result_key_id     TEXT         NULL,
  -- Kept after the sweeper NULLs the ciphertext, so the API can report "expired".
  ADD COLUMN result_expires_at TIMESTAMPTZ  NULL,
  ADD COLUMN result_too_large  BOOLEAN      NOT NULL DEFAULT false,
  ADD COLUMN failure_status    SMALLINT     NULL,
  ADD COLUMN failure_message   VARCHAR(300) NULL;

ALTER TABLE action_runs
  ADD CONSTRAINT chk_action_runs_failure_status
    CHECK (failure_status IS NULL OR failure_status BETWEEN 100 AND 599),
  ADD CONSTRAINT chk_action_runs_result_key
    CHECK ((result_encrypted IS NULL) = (result_key_id IS NULL)),
  -- 256 KiB plaintext cap (RESULT_MAX_BYTES) + 28 bytes of IV and auth tag.
  ADD CONSTRAINT chk_action_runs_result_size
    CHECK (result_encrypted IS NULL OR octet_length(result_encrypted) <= 262172);

CREATE INDEX action_runs_result_expiry_idx
  ON action_runs (result_expires_at)
  WHERE result_encrypted IS NOT NULL;

COMMIT;
