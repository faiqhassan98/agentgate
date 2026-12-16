import { encryptPayload, decryptPayload, rehashStoredPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { makeKeyRing } from '../src/config';

const RAW_KEY = Buffer.alloc(32, 0xab);
const KEY_RING = makeKeyRing(RAW_KEY);
const TOOL = 'test_tool';
const CAT_VER = 'v1.0';
const AAD = makeAad('agent-001', 'idem-key-1', TOOL, CAT_VER);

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
    tampered[12] = tampered[12]! ^ 0xff; // flip a byte in the ciphertext body
    expect(() => decryptPayload(KEY_RING, 'k1', tampered, AAD)).toThrow();
  });

  it('throws when the AAD does not match (ciphertext moved to another run)', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const differentAad = makeAad('agent-002', 'idem-key-1', TOOL, CAT_VER);
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, differentAad)).toThrow();
  });

  it('throws when AAD has a different idempotency key', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const differentAad = makeAad('agent-001', 'idem-key-different', TOOL, CAT_VER);
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, differentAad)).toThrow();
  });

  it('throws when AAD has a different tool_name', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const differentAad = makeAad('agent-001', 'idem-key-1', 'other_tool', CAT_VER);
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, differentAad)).toThrow();
  });

  it('throws when AAD has a different catalog_version', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', AAD);
    const differentAad = makeAad('agent-001', 'idem-key-1', TOOL, 'v2.0');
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
    expect(makeAad('ab', 'c', TOOL, CAT_VER)).not.toBe(makeAad('a', 'bc', TOOL, CAT_VER));
  });

  it('("a\\nb","c") and ("a","b\\nc") produce different AAD strings (newline in actorId)', () => {
    expect(makeAad('a\nb', 'c', TOOL, CAT_VER)).not.toBe(makeAad('a', 'b\nc', TOOL, CAT_VER));
  });

  it('ciphertext from ("ab","c") fails to decrypt under ("a","bc")', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', makeAad('ab', 'c', TOOL, CAT_VER));
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, makeAad('a', 'bc', TOOL, CAT_VER))).toThrow();
  });

  it('ciphertext from ("a\\nb","c") fails to decrypt under ("a","b\\nc")', () => {
    const { ciphertext } = encryptPayload(KEY_RING, '"test"', makeAad('a\nb', 'c', TOOL, CAT_VER));
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, makeAad('a', 'b\nc', TOOL, CAT_VER))).toThrow();
  });

  it('null and empty-string catalog_version are treated as same in AAD', () => {
    const aadNull  = makeAad('a', 'b', TOOL, null);
    const aadEmpty = makeAad('a', 'b', TOOL, '');
    expect(aadNull).toBe(aadEmpty);
  });

  it('null and non-empty catalog_version produce different AAD', () => {
    expect(makeAad('a', 'b', TOOL, null)).not.toBe(makeAad('a', 'b', TOOL, 'v1'));
  });

  it('non-ASCII actor uses byte length prefix, not char length', () => {
    // '€' is 1 char but 3 UTF-8 bytes; prefix must reflect byte count
    const aad = makeAad('€', 'key', TOOL, null);
    expect(aad.startsWith('3:€')).toBe(true);
  });

  it('non-ASCII actor and ASCII actor with same char-length produce different AAD', () => {
    // 'é' is 1 char but 2 bytes; 'e' is 1 char and 1 byte
    expect(makeAad('é', 'key', TOOL, null)).not.toBe(makeAad('e', 'key', TOOL, null));
  });

  it('non-ASCII encrypt/decrypt round-trip succeeds', () => {
    const aad = makeAad('actor-中文', 'idem-éclé', TOOL, 'vé');
    const { ciphertext } = encryptPayload(KEY_RING, '"hello"', aad);
    expect(decryptPayload(KEY_RING, 'k1', ciphertext, aad)).toBe('"hello"');
  });

  it('non-ASCII actor ciphertext fails to decrypt with ASCII actor of same string length', () => {
    // 'ñ' (2 bytes) vs 'n' (1 byte) — same char count, different byte length → different AAD
    const aadNonAscii = makeAad('actorñ', 'key', TOOL, null);
    const aadAscii    = makeAad('actorn', 'key', TOOL, null);
    const { ciphertext } = encryptPayload(KEY_RING, '"x"', aadNonAscii);
    expect(() => decryptPayload(KEY_RING, 'k1', ciphertext, aadAscii)).toThrow();
  });
});

describe('rehashStoredPayload', () => {
  it('returns the same hash as bindingHash on the original object', () => {
    const original = { z: 1, a: 'hello' };
    const canonical = JSON.stringify(original);
    const { ciphertext, keyId } = encryptPayload(KEY_RING, canonical, AAD);
    expect(rehashStoredPayload(KEY_RING, keyId, ciphertext, AAD, TOOL, CAT_VER))
      .toBe(bindingHash(TOOL, CAT_VER, original));
  });

  it('throws when the ciphertext is from a different run (wrong AAD)', () => {
    const { ciphertext, keyId } = encryptPayload(KEY_RING, '{"x":1}', AAD);
    const wrongAad = makeAad('other-actor', 'idem-key-1', TOOL, CAT_VER);
    expect(() => rehashStoredPayload(KEY_RING, keyId, ciphertext, wrongAad, TOOL, CAT_VER)).toThrow();
  });

  it('different tool_name produces different binding hash', () => {
    const original = { x: 1 };
    const canonical = JSON.stringify(original);
    const { ciphertext, keyId } = encryptPayload(KEY_RING, canonical, AAD);
    const h1 = rehashStoredPayload(KEY_RING, keyId, ciphertext, AAD, TOOL, CAT_VER);
    const h2 = rehashStoredPayload(KEY_RING, keyId, ciphertext, AAD, 'other_tool', CAT_VER);
    expect(h1).not.toBe(h2);
  });

  it('different catalog_version produces different binding hash', () => {
    const original = { x: 1 };
    const canonical = JSON.stringify(original);
    const { ciphertext, keyId } = encryptPayload(KEY_RING, canonical, AAD);
    const h1 = rehashStoredPayload(KEY_RING, keyId, ciphertext, AAD, TOOL, CAT_VER);
    const h2 = rehashStoredPayload(KEY_RING, keyId, ciphertext, AAD, TOOL, 'v9.0');
    expect(h1).not.toBe(h2);
  });
});
