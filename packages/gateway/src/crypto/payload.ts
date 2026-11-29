import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { payloadHash } from '../audit/canonical';

const IV_BYTES = 12;
const TAG_BYTES = 16;

/**
 * Length-prefixed AAD: collision-resistant by construction.
 * "2:ab1:c" parses as (actorId="ab", idempotencyKey="c") only;
 * "1:a2:bc" is a distinct string even though both contain the same bytes.
 */
export function makeAad(actorId: string, idempotencyKey: string): string {
  return `${actorId.length}:${actorId}${idempotencyKey.length}:${idempotencyKey}`;
}

/**
 * Encrypts a canonical-JSON string with AES-256-GCM.
 * Output layout: [12-byte IV][ciphertext][16-byte auth tag].
 * A fresh random IV is generated per call.
 */
export function encryptPayload(key: Buffer, plaintext: string, aad: string): Buffer {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, body, tag]);
}

/**
 * Decrypts a ciphertext produced by encryptPayload.
 * Throws if the auth tag does not verify (tampered, wrong key, or wrong AAD).
 */
export function decryptPayload(key: Buffer, ciphertext: Buffer, aad: string): string {
  if (ciphertext.length < IV_BYTES + TAG_BYTES) {
    throw new Error('ciphertext too short');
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
 * Decrypts the stored payload and returns its sha256 canonical hash.
 * Used just before execution to verify the stored payload matches the approved hash.
 */
export function rehashStoredPayload(key: Buffer, ciphertext: Buffer, aad: string): string {
  const plaintext = decryptPayload(key, ciphertext, aad);
  return payloadHash(JSON.parse(plaintext));
}
