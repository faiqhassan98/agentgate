-- 027 — a junk receipt can't take a genuine receipt's place.
--
-- Threat model: the agentgate_app login, no keys. Migration 026 allowed one
-- receipt per decision event (unique decision_seq_no, and correlation_id as the
-- primary key), and receipts can't be updated or deleted. A receipt the login
-- inserts for a decision that has none yet (after an outage, or before repair
-- reaches it) carries no valid signature, but it held the decision's only
-- slot: the genuine receipt could then never be stored.
--
-- Now any number of rows may name a decision. The gateway decides which one
-- counts by checking its Ed25519 signature against the gateway's own keys
-- (src/receipt/repair.ts, findReceipt): only a receipt that verifies, for this
-- exact decision event, is served, exported or treated as present. Junk rows
-- cost disk only and are reported (receipt_invalid, security: true). The
-- gateway stores at most one valid receipt per decision itself (an advisory
-- lock per decision around "is there a valid one? if not, insert").
--
-- The insert check from 026 (the receipt must name an existing decision event
-- of the same type, hash and correlation_id) and the no-update/no-delete
-- trigger from 020 stay.

ALTER TABLE approval_receipts DROP CONSTRAINT approval_receipts_pkey;
DROP INDEX approval_receipts_one_per_decision;

ALTER TABLE approval_receipts ADD COLUMN id BIGINT GENERATED ALWAYS AS IDENTITY;
ALTER TABLE approval_receipts ADD CONSTRAINT approval_receipts_pkey PRIMARY KEY (id);

CREATE INDEX approval_receipts_by_decision    ON approval_receipts (decision_seq_no, id);
CREATE INDEX approval_receipts_by_correlation ON approval_receipts (correlation_id);
