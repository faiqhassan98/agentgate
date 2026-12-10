import { encryptPayload, decryptPayload, rehashStoredPayload, makeAad } from '../src/crypto/payload';
import { payloadHash } from '../src/audit/canonical';
import { makeKeyRing } from '../src/config';

const RAW_KEY = Buffer.alloc(32, 0xab);
const KEY_RING = makeKeyRing(RAW_KEY);
const AAD = makeAad('agent-001', 'idem-key-1');

describe('encryptPayload / decryptPayload', () => {
  it('round-trips a JSON string', () => {
    const plain = JSON.stringify({ foo: 'bar', n: 42 });
    const { ciphertext } = encryptPayload(KEY_RING, plain, AAD);
    expect(decryptPayload(KEY_RING, 'k1', ciphertext, AAD)).toBe(plain);
  });

  it('produces different ciphertexts each call (random IV)', () => {
    const plain = '"hello"';
    const { ciphertext: ct1 } = encryptPayload(KEY_RING, plain, AAD);
    const { ciphertext: ct2 } = encryptPayload(KEY_RING, plain, AAD);
    expect(ct1.equals(ct2)).toBe(false);
  });

  it('returns the active key ID', () => {
    const { keyId } = encryptPayload(KEY_RING, '"x"', AAD);
    expect(keyId).toBe('k1');
  });

  it('throws on a wrong decryption key', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const badRing = makeKeyRing(Buffer.alloc(32, 0x00));
    expect(() => decryptPayload(badRing, 'k1', ciphertext, AAD)).toThrow();
  });

  it('throws when a byte is flipped (auth tag failure)', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const tampered = Buffer.from(ciphertext);
    tampered[12] ^= 0xff; // flip a byte in the ciphertext body
    expect(() => decryptPayload(KEY_RING, 'k1', tampered, AAD)).toThrow();
  });

  it('throws when the AAD does not match (ciphertext moved to another run)', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const differentAad = makeAad('agent-002', 'idem-key-1');
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, differentAad)).toThrow();
  });

  it('throws when AAD has a different idempotency key', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const differentAad = makeAad('agent-001', 'idem-key-different');
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, differentAad)).toThrow();
  });

  it('throws for a ciphertext that is too short', () => {
    expect(() => decryptPayload(KEY_RING, 'k1', Buffer.alloc(5), AAD)).toThrow(/too short/);
  });

  it('throws when decrypting with an unknown key ID', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    expect(() => decryptPayload(KEY_RING, 'nonexistent', ciphertext, AAD)).toThrow(/not found/);
  });
});

describe('makeAad collision resistance', () => {
  it('("ab","c") and ("a","bc") produce different AAD strings', () => {
    expect(makeAad('ab', 'c')).not.toBe(makeAad('a', 'bc'));
  });

  it('("a\\nb","c") and ("a","b\\nc") produce different AAD strings (newline in actorId)', () => {
    expect(makeAad('a\nb', 'c')).not.toBe(makeAad('a', 'b\nc'));
  });

  it('ciphertext from ("ab","c") fails to decrypt under ("a","bc")', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', makeAad('ab', 'c'));
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, makeAad('a', 'bc'))).toThrow();
  });

  it('ciphertext from ("a\\nb","c") fails to decrypt under ("a","b\\nc")', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', makeAad('a\nb', 'c'));
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, makeAad('a', 'b\nc'))).toThrow();
  });
});

describe('rehashStoredPayload', () => {
  it('returns the same hash as payloadHash on the original object', () => {
    const original = { z: 1, a: 'hello' };
    const canonical = JSON.stringify(original);
    const { ciphertext, keyId } = encryptPayload(KEY_RING, canonical, AAD);
    expect(rehashStoredPayload(KEY_RING, keyId, ciphertext, AAD)).toBe(payloadHash(original));
  });

  it('throws when the ciphertext is from a different run (wrong AAD)', () => {
    const { ciphertext, keyId } = encryptPayload(KEY_RING, '{"x":1}', AAD);
    expect(() => rehashStoredPayload(KEY_RING, keyId, ciphertext, makeAad('other-actor', 'idem-key-1'))).toThrow();
  });
});
