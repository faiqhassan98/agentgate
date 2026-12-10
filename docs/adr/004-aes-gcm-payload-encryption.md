# ADR 004 — AES-256-GCM payload encryption with length-prefixed AAD

**Status:** Accepted

## Context

Payloads contain agent-controlled data that may include PII or secrets.  They
must be stored encrypted at rest, and the ciphertext must be bound to the
specific run so it cannot be moved to a different run and silently decrypted.

## Decision

Payloads are encrypted with AES-256-GCM.  The key is taken from the active
entry in the `PAYLOAD_KEYS` key ring (env var, format `id:hex64[,...]`).
The key ID is stored alongside the ciphertext in `action_runs.payload_key_id`
so the correct key can be retrieved for decryption regardless of which key
was active at write time.

Additional authenticated data (AAD) is a length-prefixed concatenation of
`actorId` and `idempotencyKey`:

```
${actorId.length}:${actorId}${idempotencyKey.length}:${idempotencyKey}
```

Length-prefixing makes the AAD collision-resistant: `("ab","c")` and `("a","bc")`
produce different AAD strings even though they share the same bytes.

The GCM auth tag is included in the stored ciphertext (layout: IV | body | tag).
Decryption with wrong AAD or wrong key fails with an authentication error.

## Consequences

- Moving a ciphertext to a different `(actorId, idempotencyKey)` pair is
  detectable and fails decryption.
- Key rotation: add a new key-ring entry with a new ID, update
  `PAYLOAD_ACTIVE_KEY_ID`.  Existing ciphertexts remain readable via their
  stored `payload_key_id`.
- A fresh random 12-byte IV is generated per encryption call; `encryptPayload`
  returns `{ciphertext, keyId}`.  The IV lives inside the ciphertext buffer.
