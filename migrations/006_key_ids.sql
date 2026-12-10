-- Key-ring IDs: track which key was used to encrypt each payload and sign each audit event.
-- DEFAULT 'k1' keeps existing rows valid — the initial key ring always uses ID 'k1'.
ALTER TABLE action_runs   ADD COLUMN IF NOT EXISTS payload_key_id TEXT NOT NULL DEFAULT 'k1';
ALTER TABLE audit_events  ADD COLUMN IF NOT EXISTS hmac_key_id    TEXT NOT NULL DEFAULT 'k1';
