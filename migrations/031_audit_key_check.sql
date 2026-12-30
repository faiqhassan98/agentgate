-- 031 — a check value for each registered audit key id.
--
-- Before this migration a gateway or a CLI could run with the right key id and
-- a different key value: every genuine event under that id then failed its
-- HMAC, so its runs looked like junk (hidden by the gateway, and removed by
-- recover-runs --apply, with no warning).
--
-- check_value is HMAC-SHA256 under the key of the fixed text
-- "pactra-audit-key-check-v1\n" followed by the key id, in lowercase hex: it
-- shows whether a ring holds the right value, and nothing about the key
-- beyond what an event's HMAC already shows. Only the database owner writes it
-- (the table's grants are unchanged: gateway_role and agentgate_verifier may
-- only read it). register-audit-keys, and migrate with the gateway's ring in
-- its environment, set it once the earliest event under the id verifies with
-- the ring's value, or the id has no events; never from audit_events alone.
-- The gateway and every CLI that uses the ring refuse a registered id in their
-- ring whose check value is missing or different.
--
-- Rows are kept, with no check value: run register-audit-keys (or migrate
-- with the ring) before starting the gateways (docs/operations.md, "Upgrading
-- to migration 031").

ALTER TABLE audit_key_registry
  ADD COLUMN check_value TEXT CHECK (check_value IS NULL OR check_value ~ '^[0-9a-f]{64}$');
