/**
 * verify-evidence: offline Ed25519 evidence bundle verifier.
 *
 * No database connection. No network access. Verifies an evidence bundle
 * exported from agentgate using only the bundle file and an independently
 * obtained public key.
 *
 * Exit codes:
 *   0 — all checks passed
 *   1 — one or more verification checks failed
 *   2 — usage / file read / parse error
 *
 * Flags:
 *   <bundle.json>              Path to the evidence bundle file (required)
 *   --key-file <path>          PEM file of trusted public keys (one or more)
 *   --trust-embedded-keys      Use keys from bundle.embedded_keys (see warning)
 *   --allow-unsigned           Accept a bundle with no signature (see below)
 *
 * An unsigned bundle (no "signature", or null) fails with BUNDLE_UNSIGNED, even
 * with --key-file: without a signature nothing ties its contents to a key, and
 * anyone who can edit the file can make the chain links agree. A gateway with no
 * receipt signing key exports only unsigned bundles; --allow-unsigned checks
 * those anyway, prints a warning and reports "signed": false.
 *
 * WARNING: --trust-embedded-keys means the bundle's claim about its own signing
 * key is trusted without independent verification. Use only for local
 * inspection, never as proof for compliance or dispute resolution.
 */

import { readFileSync, existsSync } from 'node:fs';
import { createPublicKey, verify } from 'node:crypto';
import { verifyReceiptSig } from '../receipt/signer';
import { receiptKind } from './verify-receipt';
import type { ApprovalReceipt, StoredReceipt } from '../receipt/types';
import { bundleBytes } from '../services/bundleBytes';
import type { EvidenceBundle, BundleAuditEvent, EmbeddedKey } from '../services/EvidenceService';

// ---------------------------------------------------------------------------
// Arg parsing
// ---------------------------------------------------------------------------

interface ParsedArgs {
  bundleFile: string;
  keyFile: string | null;
  trustEmbedded: boolean;
  allowUnsigned: boolean;
}

function parseArgs(argv: string[]): ParsedArgs | null {
  const args = argv.slice(2);
  let bundleFile: string | null = null;
  let keyFile: string | null = null;
  let trustEmbedded = false;
  let allowUnsigned = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--key-file' && i + 1 < args.length) {
      keyFile = args[++i] ?? null;
    } else if (arg === '--trust-embedded-keys') {
      trustEmbedded = true;
    } else if (arg === '--allow-unsigned') {
      allowUnsigned = true;
    } else if (!arg.startsWith('-')) {
      if (bundleFile !== null) return null;
      bundleFile = arg;
    } else {
      return null;
    }
  }

  if (!bundleFile) return null;
  return { bundleFile, keyFile, trustEmbedded, allowUnsigned };
}

// ---------------------------------------------------------------------------
// Schema validation
// ---------------------------------------------------------------------------

function isBundleAuditEvent(v: unknown): v is BundleAuditEvent {
  if (typeof v !== 'object' || v === null) return false;
  const e = v as Record<string, unknown>;
  return (
    typeof e['seq_no'] === 'number' &&
    typeof e['event_type'] === 'string' &&
    typeof e['prev_event_hash'] === 'string' &&
    typeof e['event_hash'] === 'string' &&
    typeof e['created_at'] === 'string'
  );
}

function isStoredReceipt(v: unknown): v is StoredReceipt {
  if (typeof v !== 'object' || v === null) return false;
  const s = v as Record<string, unknown>;
  if (typeof s['signature'] !== 'string') return false;
  const r = s['receipt'];
  if (typeof r !== 'object' || r === null) return false;
  const rr = r as Record<string, unknown>;
  return (
    rr['v'] === 1 &&
    typeof rr['correlation_id'] === 'string' &&
    typeof rr['tool_name'] === 'string' &&
    typeof rr['binding_hash'] === 'string' &&
    (rr['decision'] === 'approved' || rr['decision'] === 'rejected') &&
    typeof rr['approver_id'] === 'string' &&
    typeof rr['decided_at'] === 'string' &&
    typeof rr['audit_seq_no'] === 'number' &&
    typeof rr['audit_event_hash'] === 'string' &&
    typeof rr['hash_version'] === 'number' &&
    typeof rr['key_id'] === 'string'
  );
}

const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

function isUnverifiedEvents(v: unknown): boolean {
  if (typeof v !== 'object' || v === null) return false;
  const u = v as Record<string, unknown>;
  return isCount(u['count']) && isCount(u['unknown_key_id'])
    && Array.isArray(u['seq_nos']) && (u['seq_nos'] as unknown[]).every(n => typeof n === 'number');
}

function isExcludedRuns(v: unknown): boolean {
  if (typeof v !== 'object' || v === null) return false;
  const x = v as Record<string, unknown>;
  return isCount(x['count']) && isCount(x['unverified_proposal']) && isCount(x['unknown_key_id']) && isCount(x['unproven'])
    && Array.isArray(x['unknown_key_correlation_ids']) && (x['unknown_key_correlation_ids'] as unknown[]).every(c => typeof c === 'string');
}

function isEvidenceBundle(v: unknown): v is EvidenceBundle {
  if (typeof v !== 'object' || v === null) return false;
  const b = v as Record<string, unknown>;
  if (b['v'] !== 1) return false;
  if (b['bundle_kind'] !== 'single_run' && b['bundle_kind'] !== 'agent_range') return false;
  if (typeof b['exported_at'] !== 'string') return false;
  if (!Array.isArray(b['runs'])) return false;
  if (!Array.isArray(b['embedded_keys'])) return false;
  // signature and key_id are optional (absent in unsigned bundles) or nullable
  const sig = b['signature'];
  if (sig !== undefined && sig !== null && typeof sig !== 'string') return false;
  const kid = b['key_id'];
  if (kid !== undefined && kid !== null && typeof kid !== 'string') return false;
  if (b['excluded_runs'] !== undefined && !isExcludedRuns(b['excluded_runs'])) return false;
  for (const run of b['runs'] as unknown[]) {
    if (typeof run !== 'object' || run === null) return false;
    const r = run as Record<string, unknown>;
    if (typeof r['correlation_id'] !== 'string') return false;
    if (typeof r['tool_name'] !== 'string') return false;
    if (!Array.isArray(r['audit_events'])) return false;
    for (const ev of r['audit_events'] as unknown[]) {
      if (!isBundleAuditEvent(ev)) return false;
    }
    if (r['receipt'] !== null && r['receipt'] !== undefined && !isStoredReceipt(r['receipt'])) return false;
    if (r['unverified_events'] !== undefined && !isUnverifiedEvents(r['unverified_events'])) return false;
    if (!Array.isArray(r['run_seq_nos'])) return false;
    for (const n of r['run_seq_nos'] as unknown[]) {
      if (typeof n !== 'number') return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Key loading
// ---------------------------------------------------------------------------

function loadKeysFromPemFile(filePath: string): Map<string, Buffer> | { error: string } {
  if (!existsSync(filePath)) return { error: `key file not found: ${filePath}` };
  let content: string;
  try {
    content = readFileSync(filePath, 'utf8');
  } catch (e) {
    return { error: `cannot read key file: ${(e as Error).message}` };
  }
  const result = new Map<string, Buffer>();
  // Extract all PEM public key blocks; look for optional "# key_id: <id>" comment before each block.
  const pemBlockRe = /-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----/g;
  const keyIdRe = /#\s*key[_\s]id:\s*(\S+)\s*\n/;
  let match: RegExpExecArray | null;
  let idx = 0;
  while ((match = pemBlockRe.exec(content)) !== null) {
    const pem = match[0];
    const before = content.slice(Math.max(0, match.index - 100), match.index);
    const idMatch = keyIdRe.exec(before);
    const keyId = idMatch ? idMatch[1]! : `key-${idx}`;
    try {
      const pubKey = createPublicKey(pem);
      result.set(keyId, pubKey.export({ type: 'spki', format: 'der' }) as Buffer);
    } catch (e) {
      return { error: `cannot parse public key '${keyId}': ${(e as Error).message}` };
    }
    idx++;
  }
  if (result.size === 0) return { error: 'no valid PEM public key blocks found in key file' };
  return result;
}

function loadKeysFromEmbedded(embedded: EmbeddedKey[]): Map<string, Buffer> | { error: string } {
  const result = new Map<string, Buffer>();
  for (const ek of embedded) {
    try {
      const pubKey = createPublicKey(ek.spki_pem);
      result.set(ek.key_id, pubKey.export({ type: 'spki', format: 'der' }) as Buffer);
    } catch (e) {
      return { error: `cannot parse embedded key '${ek.key_id}': ${(e as Error).message}` };
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Verification core
// ---------------------------------------------------------------------------

export interface RunVerifyEvidenceOpts {
  bundleFile: string;
  keyFile: string | null;
  trustEmbedded: boolean;
  /** Accept a bundle with no signature (from a gateway without a receipt signing key). */
  allowUnsigned?: boolean;
}

export interface RunVerifyEvidenceResult {
  exitCode: 0 | 1 | 2;
  output: string;
  warnings: string[];
}

interface FailResult {
  run_index?: number;
  reason: string;
  detail: string;
}

function verifyBundleSig(bundle: EvidenceBundle, publicKeyDer: Buffer): boolean {
  const sig = bundle.signature;
  if (!sig) return false;
  try {
    const pubKey = createPublicKey({ key: publicKeyDer, format: 'der', type: 'spki' });
    return verify(null, bundleBytes(bundle), pubKey, Buffer.from(sig, 'base64url'));
  } catch {
    return false;
  }
}

function verifyRun(
  run: EvidenceBundle['runs'][number],
  runIndex: number,
  resolvedKeys: Map<string, Buffer> | null,
): FailResult | null {
  const window = run.audit_events;

  // CHAIN_GAP: global chain window must be strictly contiguous (concurrent runs' events included)
  for (let i = 1; i < window.length; i++) {
    const prev = window[i - 1]!;
    const cur = window[i]!;
    if (cur.seq_no !== prev.seq_no + 1) {
      return {
        run_index: runIndex,
        reason: 'CHAIN_GAP',
        detail: `seq_no gap in chain window between ${prev.seq_no} and ${cur.seq_no} (run ${run.correlation_id})`,
      };
    }
  }

  // CHAIN_BREAK: each event's hash must link to the next across the full window
  for (let i = 0; i < window.length - 1; i++) {
    const cur = window[i]!;
    const next = window[i + 1]!;
    if (cur.event_hash !== next.prev_event_hash) {
      return {
        run_index: runIndex,
        reason: 'CHAIN_BREAK',
        detail: `event_hash at seq_no ${cur.seq_no} does not match prev_event_hash at seq_no ${next.seq_no} (run ${run.correlation_id})`,
      };
    }
  }

  // OWN EVENTS: run's own seq_nos must appear as an ordered subsequence of the window
  if (run.run_seq_nos && run.run_seq_nos.length > 0) {
    let wIdx = 0;
    for (const ownSeq of run.run_seq_nos) {
      while (wIdx < window.length && window[wIdx]!.seq_no < ownSeq) wIdx++;
      if (wIdx >= window.length || window[wIdx]!.seq_no !== ownSeq) {
        return {
          run_index: runIndex,
          reason: 'CHAIN_GAP',
          detail: `run event at seq_no ${ownSeq} missing from chain window (run ${run.correlation_id})`,
        };
      }
      wIdx++;
    }
  }

  // Receipt checks (only if receipt is present)
  if (run.receipt !== null && run.receipt !== undefined) {
    if (resolvedKeys === null) {
      return {
        run_index: runIndex,
        reason: 'NO_TRUSTED_KEY',
        detail: 'run has a receipt but no trusted public key was provided; use --key-file or --trust-embedded-keys',
      };
    }

    const receipt = run.receipt.receipt as ApprovalReceipt;
    const keyId = receipt.key_id;

    if (!resolvedKeys.has(keyId)) {
      return {
        run_index: runIndex,
        reason: 'SIG_KEY_NOT_FOUND',
        detail: `key_id '${keyId}' not found in provided keys (run ${run.correlation_id})`,
      };
    }

    if (receipt.correlation_id !== run.correlation_id) {
      return {
        run_index: runIndex,
        reason: 'RECEIPT_MISMATCH_CORRELATION_ID',
        detail: `receipt.correlation_id '${receipt.correlation_id}' !== run.correlation_id '${run.correlation_id}'`,
      };
    }

    if (receipt.tool_name !== run.tool_name) {
      return {
        run_index: runIndex,
        reason: 'RECEIPT_MISMATCH_TOOL_NAME',
        detail: `receipt.tool_name '${receipt.tool_name}' !== run.tool_name '${run.tool_name}'`,
      };
    }

    if (receipt.catalog_version !== run.catalog_version) {
      return {
        run_index: runIndex,
        reason: 'RECEIPT_MISMATCH_CATALOG_VERSION',
        detail: `receipt.catalog_version '${String(receipt.catalog_version)}' !== run.catalog_version '${String(run.catalog_version)}'`,
      };
    }

    if (receipt.binding_hash !== run.payload_hash) {
      return {
        run_index: runIndex,
        reason: 'RECEIPT_MISMATCH_PAYLOAD_HASH',
        detail: `receipt.binding_hash does not match run.payload_hash (run ${run.correlation_id})`,
      };
    }

    const publicKeyDer = resolvedKeys.get(keyId)!;
    const valid = verifyReceiptSig(receipt, run.receipt.signature, publicKeyDer);
    if (!valid) {
      return {
        run_index: runIndex,
        reason: 'SIG_INVALID',
        detail: `Ed25519 signature invalid for run ${run.correlation_id} (key_id: ${keyId})`,
      };
    }

    // Quorum receipt checks: for approved decisions with quorum_threshold > 1,
    // approver_ids must be present and meet the threshold.
    // Rejected decisions may have fewer votes (single reject = immediate veto) so no minimum.
    if (receipt.quorum_threshold !== undefined && receipt.quorum_threshold > 1 && receipt.decision === 'approved') {
      if (!Array.isArray(receipt.approver_ids) || receipt.approver_ids.length < receipt.quorum_threshold) {
        return {
          run_index: runIndex,
          reason: 'QUORUM_INSUFFICIENT_VOTES',
          detail: `receipt.approver_ids has ${receipt.approver_ids?.length ?? 0} entries but quorum_threshold is ${receipt.quorum_threshold} (run ${run.correlation_id})`,
        };
      }
      if (!receipt.approver_ids.includes(receipt.approver_id)) {
        return {
          run_index: runIndex,
          reason: 'QUORUM_APPROVER_NOT_IN_LIST',
          detail: `receipt.approver_id '${receipt.approver_id}' is not in receipt.approver_ids (run ${run.correlation_id})`,
        };
      }
    }
  }

  return null;
}

/** Bundles from before unverified_events: the run's own seq_nos whose window event is marked unverified. */
function unverifiedOwnEvents(run: EvidenceBundle['runs'][number]): { count: number; unknown_key_id: number; seq_nos: number[] } | null {
  const own = new Set(run.run_seq_nos);
  const seqNos = run.audit_events.filter(e => e.unverified === true && own.has(e.seq_no)).map(e => e.seq_no);
  return seqNos.length === 0 ? null : { count: seqNos.length, unknown_key_id: 0, seq_nos: seqNos.slice(0, 20) };
}

export function runVerifyEvidence(opts: RunVerifyEvidenceOpts): RunVerifyEvidenceResult {
  const { bundleFile, keyFile, trustEmbedded, allowUnsigned = false } = opts;
  const warnings: string[] = [];

  if (!existsSync(bundleFile)) {
    return { exitCode: 2, output: `bundle file not found: ${bundleFile}`, warnings };
  }
  let content: string;
  try {
    content = readFileSync(bundleFile, 'utf8');
  } catch (e) {
    return { exitCode: 2, output: `cannot read bundle file: ${(e as Error).message}`, warnings };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return { exitCode: 2, output: 'bundle file: invalid JSON', warnings };
  }

  // BUNDLE_VERSION check first
  if (typeof parsed !== 'object' || parsed === null || (parsed as Record<string, unknown>)['v'] !== 1) {
    return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'BUNDLE_VERSION', detail: 'bundle.v must be 1' }), warnings };
  }
  // BUNDLE_SCHEMA check
  if (!isEvidenceBundle(parsed)) {
    return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'BUNDLE_SCHEMA', detail: 'bundle fails schema validation' }), warnings };
  }
  const bundle = parsed;

  // BUNDLE_UNSIGNED: an unsigned bundle proves nothing about its contents, so it
  // fails whatever keys were given, unless the caller opts in.
  const signed = bundle.signature != null;
  if (!signed) {
    if (!allowUnsigned) {
      return {
        exitCode: 1,
        output: JSON.stringify({
          ok: false,
          reason: 'BUNDLE_UNSIGNED',
          detail: 'bundle has no signature, so its contents cannot be checked against any key; ' +
            'if it came from a gateway with no receipt signing key, pass --allow-unsigned to check it anyway',
        }),
        warnings,
      };
    }
    warnings.push(
      'WARNING: --allow-unsigned is set and this bundle has no signature. Only its internal consistency ' +
      'is checked (chain links, and receipts when a key is given); anyone who can edit the file can make ' +
      'it pass. Treat it as informational only, never as proof for compliance or dispute resolution.',
    );
  }

  // Resolve public keys
  let resolvedKeys: Map<string, Buffer> | null = null;

  if (keyFile !== null) {
    const result = loadKeysFromPemFile(keyFile);
    if ('error' in result) {
      return { exitCode: 2, output: result.error, warnings };
    }
    resolvedKeys = result;
  } else if (trustEmbedded) {
    warnings.push(
      "WARNING: --trust-embedded-keys is set. The bundle's own claim about its signing key " +
      'is trusted without independent verification. Use only for local inspection, ' +
      'never as proof for compliance or dispute resolution.',
    );
    if (bundle.embedded_keys.length > 0) {
      const result = loadKeysFromEmbedded(bundle.embedded_keys);
      if ('error' in result) {
        return { exitCode: 2, output: result.error, warnings };
      }
      resolvedKeys = result;
    }
  }
  // If neither --key-file nor --trust-embedded-keys: resolvedKeys stays null.

  // Bundle-level signature check — unconditional for signed bundles, before any per-run logic.
  if (bundle.signature != null) {
    if (resolvedKeys === null) {
      return {
        exitCode: 1,
        output: JSON.stringify({
          ok: false,
          reason: 'NO_TRUSTED_KEY',
          detail: 'bundle has a signature but no trusted public key was provided; use --key-file or --trust-embedded-keys',
        }),
        warnings,
      };
    }
    const bundleKeyId = bundle.key_id;
    if (!bundleKeyId || !resolvedKeys.has(bundleKeyId)) {
      return {
        exitCode: 1,
        output: JSON.stringify({
          ok: false,
          reason: 'SIG_KEY_NOT_FOUND',
          detail: `bundle.key_id '${String(bundleKeyId)}' not found in provided keys`,
        }),
        warnings,
      };
    }
    if (!verifyBundleSig(bundle, resolvedKeys.get(bundleKeyId)!)) {
      return {
        exitCode: 1,
        output: JSON.stringify({
          ok: false,
          reason: 'BUNDLE_SIG_INVALID',
          detail: 'bundle-level Ed25519 signature is invalid — bundle content may have been tampered',
        }),
        warnings,
      };
    }
  }

  // Verify each run in order
  for (let i = 0; i < bundle.runs.length; i++) {
    const run = bundle.runs[i]!;
    const fail = verifyRun(run, i, resolvedKeys);
    if (fail) {
      return { exitCode: 1, output: JSON.stringify({ ok: false, ...fail }), warnings };
    }
  }

  // What the gateway could not verify and so left out or did not use: always said here.
  const unverifiedEvents = bundle.runs.flatMap(r => {
    const u = r.unverified_events ?? unverifiedOwnEvents(r);
    return u ? [{ correlation_id: r.correlation_id, ...u }] : [];
  });
  for (const u of unverifiedEvents) {
    warnings.push(`WARNING: ${u.count} audit event(s) naming run ${u.correlation_id} could not be verified by the gateway and were not used` +
      (u.unknown_key_id > 0 ? `; ${u.unknown_key_id} of them are under an audit key id the gateway does not hold and may be genuine.` : '.'));
  }
  const excluded = bundle.excluded_runs;
  if (excluded) {
    warnings.push(`WARNING: ${excluded.count} run(s) recorded for this agent in the time range are not in the bundle because the audit log does not prove them` +
      (excluded.unknown_key_id > 0 ? `; ${excluded.unknown_key_id} of them are under an audit key id the gateway does not hold and may be genuine.` : '.'));
  }

  return {
    exitCode: 0,
    output: JSON.stringify({
      ok: true, signed, runs: bundle.runs.length, bundle_kind: bundle.bundle_kind,
      // From each receipt's signed content: receipts signed by repair after the decision,
      // and the fields a backfilled receipt could not prove.
      repaired_receipts: bundle.runs.flatMap(r => {
        if (!r.receipt) return [];
        const k = receiptKind(r.receipt.receipt as ApprovalReceipt);
        return k.repaired ? [{ correlation_id: r.correlation_id, repaired_at: k.repaired_at, unverified: k.unverified }] : [];
      }),
      ...(unverifiedEvents.length > 0 ? { unverified_events: unverifiedEvents } : {}),
      ...(excluded ? { excluded_runs: excluded } : {}),
    }),
    warnings,
  };
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function main(): void {
  const opts = parseArgs(process.argv);
  if (!opts) {
    process.stderr.write(
      'Usage: verify-evidence <bundle.json> [--key-file <path>] [--trust-embedded-keys] [--allow-unsigned]\n\n' +
      'Verification layers (in order):\n' +
      '  1. Bundle-level Ed25519 signature — checked before any per-run logic. A bundle\n' +
      '     with no signature fails with BUNDLE_UNSIGNED unless --allow-unsigned is set.\n' +
      '     Covers every field: action_class,\n' +
      '     actor_id, risk_tier, current_state, execution_result, approved_by,\n' +
      '     payload_hash, audit_events, and receipt fields. Reason: BUNDLE_SIG_INVALID.\n' +
      '  2. Per-run audit-chain link consistency — seq_no contiguity and\n' +
      '     event_hash/prev_event_hash chain linkage. Reasons: CHAIN_GAP, CHAIN_BREAK.\n' +
      '  3. Per-run receipt Ed25519 signature (when receipt is present) — plus\n' +
      '     correlation_id/tool_name/catalog_version cross-checks.\n' +
      '     Reasons: SIG_INVALID, SIG_KEY_NOT_FOUND, RECEIPT_MISMATCH_*.\n\n' +
      'Key resolution (--key-file takes precedence over --trust-embedded-keys):\n' +
      '  --key-file <path>        PEM file with one or more trusted public keys.\n' +
      '                           Each key may be preceded by "# key_id: <id>".\n' +
      '  --trust-embedded-keys    Use keys from bundle.embedded_keys.\n' +
      '                           Without a flag: signed bundles fail with NO_TRUSTED_KEY.\n\n' +
      'Unsigned bundles (from a gateway with no receipt signing key):\n' +
      '  --allow-unsigned         Check a bundle that has no signature anyway: prints a\n' +
      '                           warning and reports "signed": false. Only the chain\n' +
      '                           links (and receipts, with a key) are checked; anyone\n' +
      '                           who can edit the file can make it pass.\n\n' +
      'Exit codes: 0 = all checks pass, 1 = verification failed, 2 = usage/parse error.\n\n' +
      "WARNING: --trust-embedded-keys trusts the bundle's own claim about its signing key\n" +
      'without independent verification. Use only for local inspection, never as proof\n' +
      'for compliance or dispute resolution.\n',
    );
    process.exit(2);
  }

  const result = runVerifyEvidence(opts);

  for (const w of result.warnings) {
    process.stderr.write(w + '\n');
  }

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
