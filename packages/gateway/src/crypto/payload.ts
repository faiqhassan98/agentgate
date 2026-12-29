import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import type { KeyRing } from '../config';
import { bindingHash } from '../audit/canonical';
import { SafeMessageError } from '../logging/safeError';

const IV_BYTES = 12;
const TAG_BYTES = 16;

/**
 * Length-prefixed AAD: collision-resistant by construction.
 * Each field is prefixed with its byte length so boundaries are unambiguous.
 * Covers (actorId, idempotencyKey, toolName, catalogVersion) so a ciphertext
 * cannot be moved to a row with a different tool or catalog version.
 * catalogVersion=null is encoded as an empty string (length 0).
 */
export function makeAad(
  actorId: string, idempotencyKey: string,
  toolName: string, catalogVersion: string | null,
): string {
  const cv = catalogVersion ?? '';
  return `${Buffer.byteLength(actorId, 'utf8')}:${actorId}${Buffer.byteLength(idempotencyKey, 'utf8')}:${idempotencyKey}${Buffer.byteLength(toolName, 'utf8')}:${toolName}${Buffer.byteLength(cv, 'utf8')}:${cv}`;
}

/**
 * AAD for stored tool output. The "result:v1" prefix keeps it disjoint from payload AADs, so a
 * payload ciphertext can never decrypt as a result; the run id binds it to one row.
 */
export function makeResultAad(runId: string, actorId: string, toolName: string): string {
  return `result:v1|${Buffer.byteLength(runId, 'utf8')}:${runId}${Buffer.byteLength(actorId, 'utf8')}:${actorId}${Buffer.byteLength(toolName, 'utf8')}:${toolName}`;
}

/**
 * Encrypts a canonical-JSON string with AES-256-GCM using the ring's active key.
 * Output layout: [12-byte IV][ciphertext][16-byte auth tag].
 * Returns the ciphertext buffer and the key ID used, so callers can store it.
 */
export function encryptPayload(
  keyRing: KeyRing<Buffer>,
  plaintext: string,
  aad: string,
): { ciphertext: Buffer; keyId: string } {
  const keyId = keyRing.activeKeyId;
  const key = keyRing.keys.get(keyId);
  if (!key) throw new SafeMessageError('payload key ring: the active key ID is not in the key ring', { keyId });
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext: Buffer.concat([iv, body, tag]), keyId };
}

/**
 * Decrypts a ciphertext produced by encryptPayload.
 * keyId must be the ID stored alongside the ciphertext.
 * Throws if the auth tag does not verify (tampered, wrong key, or wrong AAD).
 */
export function decryptPayload(
  keyRing: KeyRing<Buffer>,
  keyId: string,
  ciphertext: Buffer,
  aad: string,
): string {
  const key = keyRing.keys.get(keyId);
  if (!key) throw new SafeMessageError('payload key ring: key ID not found', { keyId });
  if (ciphertext.length < IV_BYTES + TAG_BYTES) {
    throw new SafeMessageError('ciphertext too short');
  }
  const iv   = ciphertext.subarray(0, IV_BYTES);
  const tag  = ciphertext.subarray(ciphertext.length - TAG_BYTES);
  const body = ciphertext.subarray(IV_BYTES, ciphertext.length - TAG_BYTES);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
}

/**
 * Decrypts the stored payload and recomputes the binding hash.
 * Used before execution and before approve to verify stored data was not tampered.
 * toolName and catalogVersion must match the values used at proposal time.
 */
export function rehashStoredPayload(
  keyRing: KeyRing<Buffer>,
  keyId: string,
  ciphertext: Buffer,
  aad: string,
  toolName: string,
  catalogVersion: string | null,
): string {
  const plaintext = decryptPayload(keyRing, keyId, ciphertext, aad);
  return bindingHash(toolName, catalogVersion, JSON.parse(plaintext));
}
