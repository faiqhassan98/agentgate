import { canonicalize } from './canonical';
import { pemToDer } from './keyFingerprint';
import type { ReceiptKey } from './system';

/** gateway/src/receipt/types.ts ApprovalReceipt, as served by GET /approval/:id/receipt. */
export interface ApprovalReceipt {
  v: number;
  correlation_id: string;
  tool_name: string;
  catalog_version: string | null;
  binding_hash: string;
  decision: 'approved' | 'rejected';
  approver_id: string;
  decided_at: string;
  ttl_expires_at: string | null;
  audit_seq_no: number;
  audit_event_hash: string;
  hash_version: number;
  key_id: string;
  approver_ids?: string[];
  quorum_threshold?: number;
  /** Signed by the gateway's receipt repair at this time, after the decision (not at decision time). */
  repaired_at?: string;
  /** Backfilled receipts only: fields copied from the run's record that the audit log doesn't prove. */
  unverified?: string[];
}

/** How a receipt came about, from its signed content. Anything malformed reads as absent. */
export function receiptOrigin(r: ApprovalReceipt): { repairedAt: string | null; unverified: string[] } {
  const repairedAt = typeof r.repaired_at === 'string' ? r.repaired_at : null;
  const unverified = Array.isArray(r.unverified) ? r.unverified.filter((f): f is string => typeof f === 'string') : [];
  return { repairedAt, unverified };
}

/** Plain names for the receipt fields a backfilled receipt may not prove. */
export const UNVERIFIED_FIELD_LABEL: Record<string, string> = {
  ttl_expires_at: 'time limit (TTL)',
  quorum_threshold: 'quorum threshold',
};

export interface StoredReceipt { receipt: ApprovalReceipt; signature: string }

/** pass / fail are results; unavailable = couldn't run here; not_checked = nothing to compare with. */
export type CheckStatus = 'pass' | 'fail' | 'unavailable' | 'not_checked';
export type CheckId = 'signature' | 'run_id' | 'binding_hash' | 'decision' | 'audit_event' | 'approver';
export interface Check { id: CheckId; status: CheckStatus; label: string; detail: string }

/**
 * verified: every check passed. failed: at least one check failed.
 * cant_verify: nothing failed, but the signature couldn't be checked here
 * (no Ed25519 in this browser, no secure context, or the key isn't published).
 */
export type Overall = 'verified' | 'failed' | 'cant_verify';
export interface VerifyResult { overall: Overall; checks: Check[]; key: ReceiptKey | null }

/** What the run list says about the run the receipt should describe. */
export interface RunFacts {
  correlation_id: string;
  current_state: string;
  /** Binding hash from GET /runs (payload_hash); absent on an older gateway. */
  payload_hash?: string | null;
  decided_by?: string | null;
  /** This run's audit trail as the panel loaded it; null/absent = not loaded. */
  audit_events?: readonly AuditLink[] | null;
}

/** The fields of an audit event the receipt points at. */
export interface AuditLink { seq_no: number; event_type: string; event_hash?: string }

function base64urlToBytes(s: string): Uint8Array<ArrayBuffer> | null {
  let b64 = s.split('-').join('+').split('_').join('/');
  while (b64.length % 4 !== 0) b64 += '=';
  try {
    const bin = atob(b64);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/**
 * Ed25519 over the UTF-8 bytes of canonicalize(receipt), like
 * gateway/src/receipt/signer.ts. 'unavailable' when this browser can't run
 * Ed25519 in WebCrypto (or there is no WebCrypto: insecure context).
 */
export async function verifyEd25519(
  publicKeyPem: string,
  message: string,
  signatureB64url: string,
  /** null = no WebCrypto (insecure context). */
  subtle: SubtleCrypto | null = globalThis.crypto?.subtle ?? null,
): Promise<'pass' | 'fail' | 'unavailable'> {
  if (!subtle) return 'unavailable';
  let key: CryptoKey;
  try {
    key = await subtle.importKey('spki', pemToDer(publicKeyPem), { name: 'Ed25519' }, false, ['verify']);
  } catch {
    return 'unavailable';
  }
  const sig = base64urlToBytes(signatureB64url);
  if (!sig || sig.length !== 64) return 'fail';
  try {
    return (await subtle.verify({ name: 'Ed25519' }, key, sig, new TextEncoder().encode(message))) ? 'pass' : 'fail';
  } catch (err) {
    return (err as { name?: unknown } | null)?.name === 'NotSupportedError' ? 'unavailable' : 'fail';
  }
}

/** Shape check: a body that isn't a receipt fails instead of throwing. */
export function isStoredReceipt(v: unknown): v is StoredReceipt {
  if (typeof v !== 'object' || v === null) return false;
  const { receipt, signature } = v as { receipt?: unknown; signature?: unknown };
  if (typeof signature !== 'string' || typeof receipt !== 'object' || receipt === null || Array.isArray(receipt)) return false;
  const r = receipt as Record<string, unknown>;
  return typeof r['correlation_id'] === 'string' && typeof r['binding_hash'] === 'string'
    && (r['decision'] === 'approved' || r['decision'] === 'rejected') && typeof r['key_id'] === 'string'
    && typeof r['approver_id'] === 'string';
}

/** The decision a receipt must record for a run now in this state. */
function expectedDecision(state: string): 'approved' | 'rejected' {
  return state === 'rejected' ? 'rejected' : 'approved';
}

function auditEventCheck(receipt: ApprovalReceipt, trail: readonly AuditLink[] | null | undefined): Check {
  const base = { id: 'audit_event' as const, label: 'Audit event' };
  const n = receipt.audit_seq_no;
  if (!trail) {
    return { ...base, status: 'not_checked', detail: 'This run’s audit trail isn’t loaded, so the receipt’s audit event wasn’t compared.' };
  }
  const ev = trail.find(e => e.seq_no === n);
  if (!ev) {
    return { ...base, status: 'fail', detail: `This run’s audit trail has no event #${n}.` };
  }
  if (ev.event_type !== receipt.decision) {
    return { ...base, status: 'fail', detail: `Event #${n} in this run’s trail is “${ev.event_type}”, not “${receipt.decision}”.` };
  }
  if (typeof ev.event_hash !== 'string') {
    return { ...base, status: 'not_checked', detail: `The audit trail didn’t include event #${n}’s hash, so it wasn’t compared.` };
  }
  return ev.event_hash === receipt.audit_event_hash
    ? { ...base, status: 'pass', detail: `Points at event #${n} (“${ev.event_type}”) in this run’s trail, with the same event hash.` }
    : { ...base, status: 'fail', detail: `Event #${n} in this run’s trail has a different event hash.` };
}

export async function verifyReceipt(
  stored: StoredReceipt,
  keys: ReceiptKey[],
  run: RunFacts,
  /** null = no WebCrypto (insecure context). */
  subtle: SubtleCrypto | null = globalThis.crypto?.subtle ?? null,
): Promise<VerifyResult> {
  const { receipt, signature } = stored;
  const key = keys.find(k => k.id === receipt.key_id) ?? null;
  const checks: Check[] = [];

  // 1. Signature.
  let sig: CheckStatus;
  let sigDetail: string;
  if (!key) {
    sig = 'unavailable';
    sigDetail = `The gateway doesn’t publish key “${receipt.key_id}”, so the signature can’t be checked. That alone doesn’t mean the receipt was changed.`;
  } else {
    let message: string | null = null;
    try { message = canonicalize(receipt); } catch { message = null; }
    sig = message === null ? 'fail' : await verifyEd25519(key.public_key_pem, message, signature, subtle);
    sigDetail = sig === 'pass'
      ? `Ed25519 signature over the receipt is valid for key “${key.id}”.`
      : sig === 'fail'
        ? `The signature doesn’t match the receipt for key “${key.id}”: the receipt or its signature was changed, or another key signed it.`
        : 'This browser can’t check Ed25519 signatures (WebCrypto has no Ed25519 here, or the page isn’t in a secure context). Use the gateway’s verify-receipt command instead.';
  }
  checks.push({ id: 'signature', status: sig, label: 'Signature', detail: sigDetail });

  // 2. The receipt is for this run.
  const idOk = receipt.correlation_id === run.correlation_id;
  checks.push({
    id: 'run_id', status: idOk ? 'pass' : 'fail', label: 'Run ID',
    detail: idOk ? 'The receipt names this run.' : `The receipt names a different run (${receipt.correlation_id}).`,
  });

  // 3. Binding hash: the exact tool, catalog version and payload that were decided.
  if (typeof run.payload_hash === 'string' && run.payload_hash.length > 0) {
    const ok = receipt.binding_hash === run.payload_hash;
    checks.push({
      id: 'binding_hash', status: ok ? 'pass' : 'fail', label: 'Binding hash',
      detail: ok ? 'Matches this run’s binding hash (tool, catalog version and payload).' : 'Doesn’t match this run’s binding hash.',
    });
  } else {
    checks.push({ id: 'binding_hash', status: 'not_checked', label: 'Binding hash', detail: 'The run list didn’t include this run’s binding hash, so it wasn’t compared.' });
  }

  // 4. Decision.
  const want = expectedDecision(run.current_state);
  checks.push({
    id: 'decision', status: receipt.decision === want ? 'pass' : 'fail', label: 'Decision',
    detail: receipt.decision === want ? `Records “${receipt.decision}”, matching the run.` : `Records “${receipt.decision}”, but the run was ${want}.`,
  });

  // 5. The audit event the receipt points at: same seq_no, the decision's
  // event type and the same event hash, in this run's trail.
  checks.push(auditEventCheck(receipt, run.audit_events));

  // 6. Approver (when the run list names one).
  if (typeof run.decided_by === 'string') {
    const ok = receipt.approver_id === run.decided_by;
    checks.push({
      id: 'approver', status: ok ? 'pass' : 'fail', label: 'Approver',
      detail: ok ? `Names ${receipt.approver_id}, who made the decision.` : `Names ${receipt.approver_id}, but the decision was made by ${run.decided_by}.`,
    });
  }

  const overall: Overall = checks.some(c => c.status === 'fail') ? 'failed'
    : checks.every(c => c.status === 'pass') ? 'verified'
    : 'cant_verify';
  return { overall, checks, key };
}
