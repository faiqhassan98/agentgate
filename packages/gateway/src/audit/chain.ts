import { canonicalize, hmacHex } from './canonical';
import type { KeyRing } from '../config';
import { SafeMessageError } from '../logging/safeError';

export const GENESIS_HASH = '0'.repeat(64);

/** Increment when the hashedContent canonical form changes. */
export const CURRENT_HASH_VERSION = 1;

/** All recognised audit event types. Must stay in sync with the DB CHECK constraint. */
export type AuditEventType =
  | 'proposed' | 'executing' | 'escalated' | 'blocked'
  | 'approved' | 'rejected' | 'expired' | 'executed' | 'failed'
  | 'idempotency_mismatch' | 'idempotency_mismatch_capped'
  | 'outcome_unknown' | 'approval_hash_mismatch'
  | 'detail_viewed'
  | 'evidence_exported'
  | 'receipt_write_failed'
  | 'identity_created' | 'identity_rotated' | 'identity_committed' | 'identity_disabled'
  | 'quorum_vote';

/** Sorted array for parity tests (DB constraint vs TypeScript union). */
export const AUDIT_EVENT_TYPES: readonly AuditEventType[] = [
  'approval_hash_mismatch',
  'approved',
  'blocked',
  'detail_viewed',
  'escalated',
  'evidence_exported',
  'executed',
  'executing',
  'expired',
  'failed',
  'idempotency_mismatch',
  'idempotency_mismatch_capped',
  'identity_committed',
  'identity_created',
  'identity_disabled',
  'identity_rotated',
  'outcome_unknown',
  'proposed',
  'quorum_vote',
  'receipt_write_failed',
  'rejected',
];

export interface AuditEventInput {
  /** null only for identity_created / identity_rotated / identity_committed / identity_disabled events */
  actionRunId: string | null;
  eventType: string;
  actorId: string;
  toolName: string;
  payloadHash: string;
  payloadRedacted?: unknown;
  metadata?: unknown;
}

export interface ChainedEvent extends AuditEventInput {
  seqNo: number;
  prevEventHash: string;
  eventHash: string;
  hmacKeyId: string;
  createdAt: string; // ISO-8601, fixed before hashing
  hashVersion: number;
}

/** Exactly the fields covered by the HMAC. Same function for writing and verifying. */
export function hashedContent(e: Omit<ChainedEvent, 'eventHash'>): string {
  return canonicalize({
    v: e.hashVersion,
    seq_no: e.seqNo,
    action_run_id: e.actionRunId,
    event_type: e.eventType,
    actor_id: e.actorId,
    tool_name: e.toolName,
    payload_hash: e.payloadHash,
    payload_redacted: e.payloadRedacted ?? null,
    metadata: e.metadata ?? null,
    created_at: e.createdAt,
    prev_event_hash: e.prevEventHash,
    hmac_key_id: e.hmacKeyId,
  });
}

export function chainEvent(
  input: AuditEventInput,
  head: { seqNo: number; eventHash: string },
  keyRing: KeyRing<string>,
  now: Date,
): ChainedEvent {
  const key = keyRing.keys.get(keyRing.activeKeyId);
  if (!key) throw new SafeMessageError('audit key ring: the active key ID is not in the key ring', { keyId: keyRing.activeKeyId });
  const base = {
    ...input,
    seqNo: head.seqNo + 1,
    prevEventHash: head.eventHash,
    hmacKeyId: keyRing.activeKeyId,
    createdAt: now.toISOString(),
    hashVersion: CURRENT_HASH_VERSION,
  };
  return { ...base, eventHash: hmacHex(key, hashedContent(base)) };
}

export type VerifyResult = { valid: true; count: number; head: string } | { valid: false; brokenAtSeq: number; why: string };

export interface ChainVerifier {
  /**
   * Feeds a page of events (must be sorted ascending by seq_no, contiguous with prior pages).
   * Returns null while the chain remains valid, or a failure result immediately on first bad event.
   */
  feed(page: ChainedEvent[]): VerifyResult | null;
  /** Returns the final result after all pages have been fed. */
  finish(): VerifyResult;
}

/** Creates an incremental verifier that accepts pages of events across multiple feed() calls. */
export function createChainVerifier(keyRing: KeyRing<string>): ChainVerifier {
  let prev = GENESIS_HASH;
  let prevSeq = 0;
  let total = 0;
  let failure: VerifyResult | null = null;

  return {
    feed(page: ChainedEvent[]): VerifyResult | null {
      if (failure) return failure;
      for (const e of [...page].sort((a, b) => a.seqNo - b.seqNo)) {
        if (e.seqNo !== prevSeq + 1) {
          failure = { valid: false, brokenAtSeq: e.seqNo, why: 'sequence gap (row deleted?)' };
          return failure;
        }
        if (e.prevEventHash !== prev) {
          failure = { valid: false, brokenAtSeq: e.seqNo, why: 'prev_event_hash mismatch' };
          return failure;
        }
        if (e.hashVersion !== 1) {
          failure = { valid: false, brokenAtSeq: e.seqNo, why: `unknown hash_version ${e.hashVersion}` };
          return failure;
        }
        const key = keyRing.keys.get(e.hmacKeyId);
        if (!key) {
          failure = { valid: false, brokenAtSeq: e.seqNo, why: `unknown hmac_key_id '${e.hmacKeyId}'` };
          return failure;
        }
        const { eventHash, ...rest } = e;
        if (hmacHex(key, hashedContent(rest)) !== eventHash) {
          failure = { valid: false, brokenAtSeq: e.seqNo, why: 'event_hash mismatch (row altered)' };
          return failure;
        }
        prev = eventHash;
        prevSeq = e.seqNo;
        total++;
      }
      return null;
    },
    finish(): VerifyResult {
      if (failure) return failure;
      return { valid: true, count: total, head: prev };
    },
  };
}

/** Walks the chain by prev-hash linkage, in seq order. Wrapper around createChainVerifier. */
export function verifyChain(events: ChainedEvent[], keyRing: KeyRing<string>): VerifyResult {
  const verifier = createChainVerifier(keyRing);
  const result = verifier.feed(events);
  if (result) return result;
  return verifier.finish();
}
