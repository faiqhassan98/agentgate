# ADR 008 — Key rings: per-ciphertext key IDs, rotation, and chain integrity

**Status:** Accepted

## Context

Cryptographic keys must be rotatable without invalidating existing audit
events or encrypted payloads. Using a single global key means that rotation
requires re-encrypting and re-HMACing every historical record — an
unacceptable operational burden and a source of correctness risk (the chain
hash covers the HMAC, so re-HMACing re-chains everything).

Additionally, it must be possible to verify old audit events after a key
rotation, so the verifier must know which key was active when each event was
written.

## Decision

**Key ring.** Both the HMAC key (for the audit chain) and the payload
encryption key (AES-256-GCM) are configured as *key rings*: a map from
`key_id` (short alphanumeric string) to key material, plus a designated
*active key ID* for new writes.

```
AUDIT_HMAC_KEYS=k1:<32-byte-secret>,k2:<32-byte-secret>
AUDIT_HMAC_ACTIVE_KEY_ID=k2

PAYLOAD_KEYS=k1:<64-hex-AES-key>,k2:<64-hex-AES-key>
PAYLOAD_ACTIVE_KEY_ID=k2
```

**Per-record key ID storage.** Each audit event stores `hmac_key_id` in the
`audit_events` table. Each encrypted payload stores `payload_key_id` in
`action_runs`. The key ID is part of the verifiable record — it is included
inside the HMAC'd content, so it cannot be altered post-write.

**`hmac_key_id` inside the HMAC'd content.** `hashedContent` for each audit
event includes `hmac_key_id` as a field before hashing. This prevents an
attacker from changing the stored key ID to redirect verification to a
weaker key.

**`verifyChain` fails closed on an unknown key ID.** If the stored
`hmac_key_id` for an event is not present in the key ring, `verifyChain`
treats the event as tampered (returns a failed verification result). This
prevents an attacker from inserting events with a fabricated key ID that
the verifier would skip.

**Rotation procedure:**
1. Add the new key to the ring (do not remove the old one yet).
2. Update `*_ACTIVE_KEY_ID` to the new key ID.
3. Deploy. New events are written with the new key; old events remain
   verifiable via the still-present old key.
4. See the retirement rules below before removing any key.

**Key retirement rules (the two key types differ):**

*Payload encryption keys* can be retired once no non-terminal `action_run`
references the old `payload_key_id`. Terminal states (`executed`, `failed`,
`blocked`, `rejected`, `expired`) have their `payload_encrypted` field wiped
by the state machine, so a terminal run no longer needs the key. Query
`action_runs WHERE payload_key_id = $old AND current_state NOT IN (terminal
states)` before removing a payload key; retire it only when the result is
empty.

*Audit HMAC keys* must **never be deleted** as long as any `audit_event` row
was signed with them. Because audit events are append-only and permanent,
removing an HMAC key irreversibly breaks chain verification for all events
signed with that key. Treat HMAC keys as write-once: add new ones for
rotation, but never remove old ones from the key ring.

## Consequences

- Zero-downtime key rotation: old events stay verifiable while new events
  use the rotated key.
- The audit log grows by one `hmac_key_id` column, but this is small.
- `verifyChain` must carry the full key ring — a single key parameter is
  insufficient.
- Payload keys have a clear retirement condition and can be removed after
  all non-terminal runs referencing them are resolved.
- Audit HMAC keys accumulate in the key ring permanently. Operators should
  treat the HMAC key ring as append-only configuration and plan key-ring size
  accordingly.
