import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { canonicalize } from '../audit/canonical';
import type { ApprovalReceipt, StoredReceipt } from './types';
import type { KeyRing } from '../config';
import { SafeMessageError } from '../logging/safeError';

export interface ReceiptKeyPair {
  privateKey: Buffer; // PKCS#8 DER
  publicKey: Buffer;  // SubjectPublicKeyInfo DER
}

export function signReceipt(
  receipt: ApprovalReceipt,
  keyRing: KeyRing<ReceiptKeyPair>,
): StoredReceipt {
  const keyId = receipt.key_id;
  const pair = keyRing.keys.get(keyId);
  if (!pair) throw new SafeMessageError('receipt signer: key ID not in key ring', { keyId });
  const canonical = canonicalize(receipt);
  const privKey = createPrivateKey({ key: pair.privateKey, format: 'der', type: 'pkcs8' });
  const sigBuf = sign(null, Buffer.from(canonical), privKey);
  return { receipt, signature: sigBuf.toString('base64url') };
}

export function verifyReceiptSig(
  receipt: ApprovalReceipt,
  signature: string,
  publicKeyDer: Buffer,
): boolean {
  try {
    const canonical = canonicalize(receipt);
    const pubKey = createPublicKey({ key: publicKeyDer, format: 'der', type: 'spki' });
    const sigBuf = Buffer.from(signature, 'base64url');
    return verify(null, Buffer.from(canonical), pubKey, sigBuf);
  } catch {
    return false;
  }
}
