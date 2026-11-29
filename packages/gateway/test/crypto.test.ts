import { encryptPayload, decryptPayload, rehashStoredPayload, makeAad } from '../src/crypto/payload';
import { payloadHash } from '../src/audit/canonical';

const KEY = Buffer.alloc(32, 0xab);
const AAD = makeAad('agent-001', 'idem-key-1');

describe('encryptPayload / decryptPayload', () => {
  it('round-trips a JSON string', () => {
    const plain = JSON.stringify({ foo: 'bar', n: 42 });
    const ct = encryptPayload(KEY, plain, AAD);
    expect(decryptPayload(KEY, ct, AAD)).toBe(plain);
  });

  it('produces different ciphertexts each call (random IV)', () => {
    const plain = '"hello"';
    const ct1 = encryptPayload(KEY, plain, AAD);
    const ct2 = encryptPayload(KEY, plain, AAD);
    expect(ct1.equals(ct2)).toBe(false);
  });

  it('throws on a wrong decryption key', () => {
    const ct = encryptPayload(KEY, '"test"', AAD);
    const badKey = Buffer.alloc(32, 0x00);
    expect(() => decryptPayload(badKey, ct, AAD)).toThrow();
  });

  it('throws when a byte is flipped (auth tag failure)', () => {
    const ct = encryptPayload(KEY, '"test"', AAD);
    const tampered = Buffer.from(ct);
    tampered[12] ^= 0xff; // flip a byte in the ciphertext body
    expect(() => decryptPayload(KEY, tampered, AAD)).toThrow();
  });

  it('throws when the AAD does not match (ciphertext moved to another run)', () => {
    const ct = encryptPayload(KEY, '"test"', AAD);
    const differentAad = makeAad('agent-002', 'idem-key-1');
    expect(() => decryptPayload(KEY, ct, differentAad)).toThrow();
  });

  it('throws when AAD has a different idempotency key', () => {
    const ct = encryptPayload(KEY, '"test"', AAD);
    const differentAad = makeAad('agent-001', 'idem-key-different');
    expect(() => decryptPayload(KEY, ct, differentAad)).toThrow();
  });

  it('throws for a ciphertext that is too short', () => {
    expect(() => decryptPayload(KEY, Buffer.alloc(5), AAD)).toThrow(/too short/);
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
    const ct = encryptPayload(KEY, '"test"', makeAad('ab', 'c'));
    expect(() => decryptPayload(KEY, ct, makeAad('a', 'bc'))).toThrow();
  });

  it('ciphertext from ("a\\nb","c") fails to decrypt under ("a","b\\nc")', () => {
    const ct = encryptPayload(KEY, '"test"', makeAad('a\nb', 'c'));
    expect(() => decryptPayload(KEY, ct, makeAad('a', 'b\nc'))).toThrow();
  });
});

describe('rehashStoredPayload', () => {
  it('returns the same hash as payloadHash on the original object', () => {
    const original = { z: 1, a: 'hello' };
    const canonical = JSON.stringify(original);
    const ct = encryptPayload(KEY, canonical, AAD);
    expect(rehashStoredPayload(KEY, ct, AAD)).toBe(payloadHash(original));
  });

  it('throws when the ciphertext is from a different run (wrong AAD)', () => {
    const ct = encryptPayload(KEY, '{"x":1}', AAD);
    expect(() => rehashStoredPayload(KEY, ct, makeAad('other-actor', 'idem-key-1'))).toThrow();
  });
});
