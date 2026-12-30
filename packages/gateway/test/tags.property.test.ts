/**
 * Keyed tags (src/audit/tags.ts, migration 028): deterministic per input and
 * key id, different for different inputs, keys and domains, and absent when the
 * key is not in the ring.
 */
import fc from 'fast-check';
import { createHmac } from 'node:crypto';
import { executionClaimTag, idempotencyTag, receiptSlotTag } from '../src/audit/tags';
import { makeKeyRing } from '../src/config';

const ring = { keys: new Map([['k1', 'tag-test-key-one-that-is-32-chars!!'], ['k2', 'tag-test-key-two-that-is-32-chars!!']]), activeKeyId: 'k2' };
const hex64 = fc.stringMatching(/^[0-9a-f]{64}$/);
const seq = fc.integer({ min: 1, max: Number.MAX_SAFE_INTEGER });
const HEX = /^[0-9a-f]{64}$/;

describe('receiptSlotTag', () => {
  it('is keyed by the decision event\'s own key, not the active one', () => {
    fc.assert(fc.property(seq, hex64, (s, h) => {
      const a = receiptSlotTag(ring, { seqNo: s, eventHash: h, hmacKeyId: 'k1' });
      expect(a).toMatch(HEX);
      expect(receiptSlotTag({ ...ring, activeKeyId: 'k1' }, { seqNo: s, eventHash: h, hmacKeyId: 'k1' })).toBe(a);
      expect(receiptSlotTag(ring, { seqNo: s, eventHash: h, hmacKeyId: 'k2' })).not.toBe(a);
    }));
  });

  it('differs for any other seq_no or event hash', () => {
    fc.assert(fc.property(seq, seq, hex64, hex64, (s1, s2, h1, h2) => {
      fc.pre(s1 !== s2 || h1 !== h2);
      expect(receiptSlotTag(ring, { seqNo: s1, eventHash: h1, hmacKeyId: 'k1' }))
        .not.toBe(receiptSlotTag(ring, { seqNo: s2, eventHash: h2, hmacKeyId: 'k1' }));
    }));
  });

  it('is null when the event\'s key is not in the ring', () => {
    expect(receiptSlotTag(ring, { seqNo: 1, eventHash: 'a'.repeat(64), hmacKeyId: 'gone' })).toBeNull();
  });

  it('is not the plain HMAC of the parts, nor any other domain\'s tag', () => {
    const key = ring.keys.get('k1')!;
    const t = receiptSlotTag(ring, { seqNo: 7, eventHash: 'b'.repeat(64), hmacKeyId: 'k1' });
    expect(t).not.toBe(createHmac('sha256', key).update(`7${'b'.repeat(64)}`).digest('hex'));
    expect(t).not.toBe(executionClaimTag(ring, '7', 'k1'));
    expect(idempotencyTag(key, '7', 'b'.repeat(64))).not.toBe(t);
  });
});

describe('executionClaimTag', () => {
  it('is the same on every instance for one run, different per run and per proposal key', () => {
    fc.assert(fc.property(fc.uuid(), fc.uuid(), (a, b) => {
      fc.pre(a !== b);
      expect(executionClaimTag(ring, a, 'k1')).toBe(executionClaimTag({ ...ring, activeKeyId: 'k1' }, a, 'k1'));
      expect(executionClaimTag(ring, a, 'k1')).not.toBe(executionClaimTag(ring, b, 'k1'));
      expect(executionClaimTag(ring, a, 'k1')).not.toBe(executionClaimTag(ring, a, 'k2'));
    }));
    expect(executionClaimTag(makeKeyRing('x'.repeat(32)), '00000000-0000-4000-8000-000000000000', 'gone')).toBeNull();
  });
});

describe('idempotencyTag', () => {
  it('separates the actor from the key (length-prefixed parts)', () => {
    const key = 'tag-test-redaction-key-that-32-chars';
    fc.assert(fc.property(fc.string({ minLength: 1, maxLength: 20 }), fc.string({ minLength: 1, maxLength: 20 }), fc.string({ minLength: 1, maxLength: 20 }), (a, b, c) => {
      // ("ab", "c") and ("a", "bc") must not collide.
      expect(idempotencyTag(key, a + b, c)).not.toBe(idempotencyTag(key, a, b + c));
    }));
    expect(idempotencyTag(key, 'agent', 'k')).toMatch(HEX);
    expect(idempotencyTag(key, 'agent', 'k')).toBe(idempotencyTag(key, 'agent', 'k'));
    expect(idempotencyTag(`${key}!`, 'agent', 'k')).not.toBe(idempotencyTag(key, 'agent', 'k'));
  });
});
