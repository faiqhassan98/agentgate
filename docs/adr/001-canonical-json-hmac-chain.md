# ADR 001 — Canonical JSON + HMAC-SHA256 audit chain

**Status:** Accepted

## Context

Audit events must be tamper-evident: a compromised DB row should be detectable
even without a second storage tier. We need a scheme that is deterministic
(verifiable offline), cheap to compute, and that leaves no gaps when a
transaction rolls back.

## Decision

Each event is HMAC-SHA256 signed over a canonical (key-sorted, depth-limited)
JSON representation that includes `prev_event_hash` and `hmac_key_id`.
`seq_no` comes from a single `audit_chain_head` row (not a sequence), so a
rolled-back write leaves no gap.  Concurrent appends are serialised by
`SELECT ... FOR UPDATE` on that row; they cannot deadlock because every write
path acquires the same single-row lock in the same order.

`hmac_key_id` is part of the signed content so that swapping keys across events
is detectable.  `verifyChain` fails on an unknown key ID rather than silently
using the wrong key.

## Consequences

- Chain verification is a full table scan: acceptable for the audit log sizes
  expected in v0.1 (thousands to low millions of rows).
- Rolling back a failed proposal discards the in-memory `TxAudit` buffer; no
  row is written, so no gap appears in `seq_no`.
- The HMAC key must be rotated by adding a new key-ring entry and updating
  `AUDIT_HMAC_ACTIVE_KEY_ID`; old entries remain to verify historical rows.
