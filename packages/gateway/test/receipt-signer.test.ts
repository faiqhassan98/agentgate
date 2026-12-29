import { generateKeyPairSync } from 'node:crypto';
import { signReceipt, verifyReceiptSig } from '../src/receipt/signer';
import type { ReceiptKeyPair } from '../src/receipt/signer';
import { makeKeyRing } from '../src/config';
import type { ApprovalReceipt } from '../src/receipt/types';

function generateTestPair(): ReceiptKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
  });
  return { privateKey: Buffer.from(privateKey), publicKey: Buffer.from(publicKey) };
}

function makeReceipt(overrides: Partial<ApprovalReceipt> = {}): ApprovalReceipt {
  return {
    v: 1,
    correlation_id: 'test-corr-id',
    tool_name: 'test_tool',
    catalog_version: 'abc123',
    binding_hash: 'a'.repeat(64),
    decision: 'approved',
    approver_id: 'approver-001',
    decided_at: '2026-01-01T00:00:00.000Z',
    ttl_expires_at: null,
    audit_seq_no: 42,
    audit_event_hash: 'b'.repeat(64),
    hash_version: 1,
    key_id: 'k1',
    ...overrides,
  };
}

describe('signReceipt / verifyReceiptSig', () => {
  const pair = generateTestPair();
  const keyRing = makeKeyRing(pair, 'k1');

  it('signReceipt produces a valid base64url signature', () => {
    const receipt = makeReceipt();
    const stored = signReceipt(receipt, keyRing);
    expect(stored.receipt).toEqual(receipt);
    expect(typeof stored.signature).toBe('string');
    // base64url: no +, /, or =
    expect(stored.signature).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it('verifyReceiptSig returns true for the correct key and unmodified receipt', () => {
    const receipt = makeReceipt();
    const { signature } = signReceipt(receipt, keyRing);
    expect(verifyReceiptSig(receipt, signature, pair.publicKey)).toBe(true);
  });

  it('verifyReceiptSig returns false for a tampered receipt field', () => {
    const receipt = makeReceipt();
    const { signature } = signReceipt(receipt, keyRing);
    const tampered = { ...receipt, decision: 'rejected' as const };
    expect(verifyReceiptSig(tampered, signature, pair.publicKey)).toBe(false);
  });

  it('verifyReceiptSig returns false for a tampered binding_hash', () => {
    const receipt = makeReceipt();
    const { signature } = signReceipt(receipt, keyRing);
    const tampered = { ...receipt, binding_hash: 'c'.repeat(64) };
    expect(verifyReceiptSig(tampered, signature, pair.publicKey)).toBe(false);
  });

  it('verifyReceiptSig returns false for a wrong public key', () => {
    const receipt = makeReceipt();
    const { signature } = signReceipt(receipt, keyRing);
    const wrongPair = generateTestPair();
    expect(verifyReceiptSig(receipt, signature, wrongPair.publicKey)).toBe(false);
  });

  it('verifyReceiptSig returns false for a corrupted signature', () => {
    const receipt = makeReceipt();
    signReceipt(receipt, keyRing);
    expect(verifyReceiptSig(receipt, 'badsig', pair.publicKey)).toBe(false);
  });

  it('signReceipt throws if key_id is not in key ring', () => {
    const receipt = makeReceipt({ key_id: 'missing-key' });
    expect(() => signReceipt(receipt, keyRing)).toThrow('receipt signer: key ID not in key ring');
    try { signReceipt(receipt, keyRing); } catch (e) {
      expect((e as Error).message).not.toContain('missing-key');
      expect((e as { details?: unknown }).details).toEqual({ keyId: 'missing-key' });
    }
  });

  it('round-trips a rejected receipt', () => {
    const receipt = makeReceipt({ decision: 'rejected' });
    const stored = signReceipt(receipt, keyRing);
    expect(verifyReceiptSig(stored.receipt, stored.signature, pair.publicKey)).toBe(true);
  });
});
