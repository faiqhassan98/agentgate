-- 025 — let the retention purge delete runs that have a receipt or quorum votes.
--
-- purgeTerminalRuns deletes past-retention action_runs in batches. Two foreign
-- keys made that fail with 23503 (foreign_key_violation), so one such run
-- stopped the whole batch, every cycle:
--
--   approval_receipts.correlation_id → action_runs(correlation_id) ON DELETE RESTRICT (020)
--   quorum_votes.action_run_id       → action_runs(id), no delete action (022)
--
-- 1. approval_receipts: drop the foreign key. A receipt is a signed record of
--    an approver's decision and outlives its run, like the audit events (which
--    have no foreign key to action_runs either). Rows stay immutable: the
--    approval_receipts_no_mutate trigger (020) still blocks UPDATE and DELETE.
--    Receipts are only written by ApprovalService just after a decision on a
--    run it has read (the run's retention date is then days away), and each one
--    names the audit event that recorded the decision (audit_seq_no,
--    audit_event_hash), so dropping the key doesn't let a receipt name a run
--    that never existed.
--
-- 2. quorum_votes: recreate the foreign key with ON DELETE CASCADE. The votes
--    are working state for an open quorum; each one is already in the audit log
--    as a quorum_vote event, and approved receipts carry approver_ids.
--
-- After this, quorum_votes is the only table with a foreign key to action_runs
-- (pending_approval's went with that table in 015).
--
-- No grants change: the cascade runs with the referencing table owner's rights,
-- so gateway_role still needs no DELETE on quorum_votes.

ALTER TABLE approval_receipts
  DROP CONSTRAINT IF EXISTS approval_receipts_correlation_id_fkey;

ALTER TABLE quorum_votes
  DROP CONSTRAINT IF EXISTS quorum_votes_action_run_id_fkey;

ALTER TABLE quorum_votes
  ADD CONSTRAINT quorum_votes_action_run_id_fkey
    FOREIGN KEY (action_run_id) REFERENCES action_runs(id) ON DELETE CASCADE;
