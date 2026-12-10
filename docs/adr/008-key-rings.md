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
4. After confirming all in-flight operations have committed, remove the
   old key from the ring.

## Consequences

- Zero-downtime key rotation: old events stay verifiable while new events
  use the rotated key.
- The audit log grows by one `hmac_key_id` column, but this is small.
- `verifyChain` must carry the full key ring — a single key parameter is
  insufficient.
- Operators must retain old key material until after rotation is confirmed
  complete, or historical events will become unverifiable.
