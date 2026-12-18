import { generateKeyPairSync, createPublicKey } from 'node:crypto';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { runVerifyReceipt } from '../src/cli/verify-receipt';
import { signReceipt } from '../src/receipt/signer';
import { makeKeyRing } from '../src/config';
import type { ReceiptKeyPair } from '../src/receipt/signer';
import type { ApprovalReceipt, StoredReceipt } from '../src/receipt/types';

function generateTestPair(): ReceiptKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
  });
  return { privateKey: Buffer.from(privateKey), publicKey: Buffer.from(publicKey) };
}

function makeReceipt(keyId = 'k1'): ApprovalReceipt {
  return {
    v: 1,
    correlation_id: 'cli-test-corr',
    tool_name: 'test_tool',
    catalog_version: null,
    binding_hash: 'a'.repeat(64),
    decision: 'approved',
    approver_id: 'approver-001',
    decided_at: '2026-01-01T00:00:00.000Z',
    ttl_expires_at: null,
    audit_seq_no: 1,
    audit_event_hash: 'b'.repeat(64),
    hash_version: 1,
    key_id: keyId,
  };
}

describe('verify-receipt CLI', () => {
  const pair = generateTestPair();
  const keyRing = makeKeyRing(pair, 'k1');
  const pubPem = createPublicKey({ key: pair.publicKey, format: 'der', type: 'spki' })
    .export({ type: 'spki', format: 'pem' }) as string;

  let tmpDir: string;
  let receiptFile: string;
  let pubKeyFile: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'verify-receipt-test-'));
    receiptFile = join(tmpDir, 'receipt.json');
    pubKeyFile = join(tmpDir, 'pubkey.pem');
    writeFileSync(pubKeyFile, pubPem);
  });

  it('exit 0 for valid receipt + correct public key', () => {
    const receipt = makeReceipt();
    const stored: StoredReceipt = signReceipt(receipt, keyRing);
    writeFileSync(receiptFile, JSON.stringify(stored));
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: pubKeyFile });
    expect(result.exitCode).toBe(0);
    const output = JSON.parse(result.output) as { ok: boolean; receipt: ApprovalReceipt };
    expect(output.ok).toBe(true);
    expect(output.receipt.correlation_id).toBe('cli-test-corr');
  });

  it('exit 1 for tampered receipt field', () => {
    const receipt = makeReceipt();
    const stored = signReceipt(receipt, keyRing);
    // Tamper decision after signing
    const tampered: StoredReceipt = { receipt: { ...stored.receipt, decision: 'rejected' }, signature: stored.signature };
    writeFileSync(receiptFile, JSON.stringify(tampered));
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: pubKeyFile });
    expect(result.exitCode).toBe(1);
    const output = JSON.parse(result.output) as { ok: boolean };
    expect(output.ok).toBe(false);
  });

  it('exit 1 for wrong public key', () => {
    const receipt = makeReceipt();
    const stored = signReceipt(receipt, keyRing);
    writeFileSync(receiptFile, JSON.stringify(stored));
    // Write wrong public key
    const wrongPair = generateTestPair();
    const wrongPem = createPublicKey({ key: wrongPair.publicKey, format: 'der', type: 'spki' })
      .export({ type: 'spki', format: 'pem' }) as string;
    const wrongPubKeyFile = join(tmpDir, 'wrong_pubkey.pem');
    writeFileSync(wrongPubKeyFile, wrongPem);
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: wrongPubKeyFile });
    expect(result.exitCode).toBe(1);
  });

  it('exit 2 for missing receipt file', () => {
    const result = runVerifyReceipt({ receiptFile: join(tmpDir, 'nonexistent.json'), publicKeyFile: pubKeyFile });
    expect(result.exitCode).toBe(2);
    expect(result.output).toContain('not found');
  });

  it('exit 2 for missing public key file', () => {
    const receipt = makeReceipt();
    const stored = signReceipt(receipt, keyRing);
    writeFileSync(receiptFile, JSON.stringify(stored));
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: join(tmpDir, 'nonexistent.pem') });
    expect(result.exitCode).toBe(2);
    expect(result.output).toContain('not found');
  });

  it('exit 2 for garbage JSON in receipt file', () => {
    writeFileSync(receiptFile, 'not valid json {{{');
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: pubKeyFile });
    expect(result.exitCode).toBe(2);
    expect(result.output).toContain('invalid JSON');
  });

  it('exit 2 for receipt file missing "receipt" field', () => {
    writeFileSync(receiptFile, JSON.stringify({ signature: 'abc' }));
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: pubKeyFile });
    expect(result.exitCode).toBe(2);
  });

  it('exit 2 for receipt file missing "signature" field', () => {
    const receipt = makeReceipt();
    writeFileSync(receiptFile, JSON.stringify({ receipt }));
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: pubKeyFile });
    expect(result.exitCode).toBe(2);
  });

  it('accepts base64url DER public key (not PEM)', () => {
    const receipt = makeReceipt();
    const stored = signReceipt(receipt, keyRing);
    writeFileSync(receiptFile, JSON.stringify(stored));
    const derB64File = join(tmpDir, 'pubkey.b64url');
    writeFileSync(derB64File, pair.publicKey.toString('base64url'));
    const result = runVerifyReceipt({ receiptFile, publicKeyFile: derB64File });
    expect(result.exitCode).toBe(0);
  });
});
