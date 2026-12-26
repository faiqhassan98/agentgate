import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createPublicKey } from 'node:crypto';
import { canonicalize } from '../src/audit/canonical';
import { verifyReceiptSig } from '../src/receipt/signer';
import type { ApprovalReceipt } from '../src/receipt/types';

// Shared vectors (also used by the UI's browser verifier). Regenerate with
// scripts/generate-receipt-vectors.js; this test keeps them honest against
// the gateway's canonical form and verifier.

interface Vector { name: string; valid: boolean; receipt: ApprovalReceipt; canonical: string; signature: string }
const raw = readFileSync(join(__dirname, 'fixtures', 'receipt-vectors.json'), 'utf8');
const file = JSON.parse(raw) as { key: { key_id: string; public_key_pem: string }; vectors: Vector[] };
const publicKeyDer = createPublicKey(file.key.public_key_pem).export({ type: 'spki', format: 'der' });

describe('receipt test vectors', () => {
  it('hold a public key only', () => {
    expect(raw).not.toMatch(/PRIVATE KEY/);
    expect(file.key.public_key_pem).toMatch(/^-----BEGIN PUBLIC KEY-----/);
  });

  it('cover valid, tampered and wrong-key receipts', () => {
    const names = file.vectors.map(v => v.name);
    expect(file.vectors.filter(v => v.valid).length).toBeGreaterThanOrEqual(5);
    expect(names).toEqual(expect.arrayContaining(['tampered_decision', 'tampered_binding_hash', 'signed_by_unpublished_key', 'unicode', 'reversed_keys']));
  });

  it.each(file.vectors.map(v => [v.name, v] as const))('%s: canonical form matches the gateway byte for byte', (_name, v) => {
    expect(canonicalize(v.receipt)).toBe(v.canonical);
  });

  it.each(file.vectors.map(v => [v.name, v] as const))('%s: gateway verifier agrees (valid=%s)', (_name, v) => {
    expect(verifyReceiptSig(v.receipt, v.signature, publicKeyDer)).toBe(v.valid);
  });
});
