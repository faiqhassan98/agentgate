/**
 * verify-receipt: offline Ed25519 receipt verifier.
 *
 * No database connection. No network access. Verifies an approval receipt
 * using only the receipt file and a public key — works even if the gateway
 * is offline or decommissioned.
 *
 * Exit codes:
 *   0 — signature valid (JSON with verified receipt fields on stdout)
 *   1 — signature invalid or receipt tampered
 *   2 — usage / file read / parse error
 */

import { readFileSync, existsSync } from 'node:fs';
import { createPublicKey } from 'node:crypto';
import { verifyReceiptSig } from '../receipt/signer';
import type { ApprovalReceipt, StoredReceipt } from '../receipt/types';

// ---------------------------------------------------------------------------
// Arg parsing
// ---------------------------------------------------------------------------

function parseArgs(argv: string[]): { receiptFile: string; publicKeyFile: string } | null {
  let receiptFile: string | null = null;
  let publicKeyFile: string | null = null;
  const args = argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--receipt' && i + 1 < args.length) {
      receiptFile = args[++i] ?? null;
    } else if (args[i] === '--public-key' && i + 1 < args.length) {
      publicKeyFile = args[++i] ?? null;
    } else {
      return null;
    }
  }
  if (!receiptFile || !publicKeyFile) return null;
  return { receiptFile, publicKeyFile };
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

function isApprovalReceipt(v: unknown): v is ApprovalReceipt {
  if (typeof v !== 'object' || v === null) return false;
  const r = v as Record<string, unknown>;
  return (
    r['v'] === 1 &&
    typeof r['correlation_id'] === 'string' &&
    typeof r['tool_name'] === 'string' &&
    typeof r['binding_hash'] === 'string' &&
    (r['decision'] === 'approved' || r['decision'] === 'rejected') &&
    typeof r['approver_id'] === 'string' &&
    typeof r['decided_at'] === 'string' &&
    typeof r['audit_seq_no'] === 'number' &&
    typeof r['audit_event_hash'] === 'string' &&
    typeof r['hash_version'] === 'number' &&
    typeof r['key_id'] === 'string'
  );
}

function isStoredReceipt(v: unknown): v is StoredReceipt {
  if (typeof v !== 'object' || v === null) return false;
  const s = v as Record<string, unknown>;
  return isApprovalReceipt(s['receipt']) && typeof s['signature'] === 'string';
}

/**
 * How the receipt came about, from its signed content: repaired (signed by
 * receipt repair after the decision, not at decision time) and the fields a
 * backfilled receipt could not prove. Both are covered by the signature.
 */
export function receiptKind(receipt: ApprovalReceipt): { repaired: boolean; repaired_at: string | null; unverified: string[] } {
  return {
    repaired: typeof receipt.repaired_at === 'string',
    repaired_at: typeof receipt.repaired_at === 'string' ? receipt.repaired_at : null,
    unverified: Array.isArray(receipt.unverified) ? receipt.unverified.filter((f): f is NonNullable<ApprovalReceipt['unverified']>[number] => typeof f === 'string') : [],
  };
}

// ---------------------------------------------------------------------------
// runVerifyReceipt — testable core
// ---------------------------------------------------------------------------

export interface RunVerifyReceiptOpts {
  receiptFile: string;
  publicKeyFile: string;
}

export interface RunVerifyReceiptResult {
  exitCode: 0 | 1 | 2;
  output: string;
}

export function runVerifyReceipt(opts: RunVerifyReceiptOpts): RunVerifyReceiptResult {
  const { receiptFile, publicKeyFile } = opts;

  // Read receipt file.
  if (!existsSync(receiptFile)) {
    return { exitCode: 2, output: `receipt file not found: ${receiptFile}` };
  }
  let receiptContent: string;
  try {
    receiptContent = readFileSync(receiptFile, 'utf8');
  } catch (e) {
    return { exitCode: 2, output: `cannot read receipt file: ${(e as Error).message}` };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(receiptContent);
  } catch {
    return { exitCode: 2, output: 'receipt file: invalid JSON' };
  }
  if (!isStoredReceipt(parsed)) {
    return { exitCode: 2, output: 'receipt file: missing or invalid "receipt" or "signature" fields' };
  }
  const { receipt, signature } = parsed;

  // Read public key file.
  if (!existsSync(publicKeyFile)) {
    return { exitCode: 2, output: `public key file not found: ${publicKeyFile}` };
  }
  let keyContent: string;
  try {
    keyContent = readFileSync(publicKeyFile, 'utf8').trim();
  } catch (e) {
    return { exitCode: 2, output: `cannot read public key file: ${(e as Error).message}` };
  }

  // Load public key: accept PEM (-----BEGIN PUBLIC KEY-----) or base64url DER.
  let publicKeyDer: Buffer;
  try {
    if (keyContent.startsWith('-----BEGIN')) {
      const pubKey = createPublicKey(keyContent);
      publicKeyDer = pubKey.export({ type: 'spki', format: 'der' }) as Buffer;
    } else {
      publicKeyDer = Buffer.from(keyContent, 'base64url');
    }
  } catch (e) {
    return { exitCode: 2, output: `public key file: cannot parse key: ${(e as Error).message}` };
  }

  // Verify signature.
  const valid = verifyReceiptSig(receipt, signature, publicKeyDer);
  if (!valid) {
    return {
      exitCode: 1,
      output: JSON.stringify({ ok: false, reason: 'signature verification failed — receipt may be tampered' }),
    };
  }

  return {
    exitCode: 0,
    output: JSON.stringify({ ok: true, ...receiptKind(receipt), receipt }),
  };
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function main(): void {
  const opts = parseArgs(process.argv);
  if (!opts) {
    process.stderr.write('Usage: verify-receipt --receipt <file> --public-key <file>\n');
    process.exit(2);
  }

  const result = runVerifyReceipt(opts);

  if (result.exitCode === 2) {
    process.stderr.write(result.output + '\n');
  } else {
    process.stdout.write(result.output + '\n');
  }
  process.exit(result.exitCode);
}

if (require.main === module) {
  main();
}
