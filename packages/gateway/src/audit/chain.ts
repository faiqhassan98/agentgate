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

/**
 * Why one event's own hash is wrong, or null if it is right: a known hash
 * version, a key ID in the ring, and an HMAC over exactly hashedContent().
 * The single per-event check: the chain verifier and receipt repair both use it.
 */
export function eventHashProblem(e: ChainedEvent, keyRing: KeyRing<string>): string | null {
  if (e.hashVersion !== 1) return `unknown hash_version ${e.hashVersion}`;
  const key = keyRing.keys.get(e.hmacKeyId);
  if (!key) return `unknown hmac_key_id '${e.hmacKeyId}'`;
  const { eventHash, ...rest } = e;
  if (hmacHex(key, hashedContent(rest)) !== eventHash) return 'event_hash mismatch (row altered)';
  return null;
}

/**
 * Why e does not follow prev in the chain, or null if it does. prev is the
 * event just before it (null = e is the first event, after the genesis hash).
 */
export function linkProblem(prev: { seqNo: number; eventHash: string } | null, e: ChainedEvent): string | null {
  const prevSeq = prev?.seqNo ?? 0;
  const prevHash = prev?.eventHash ?? GENESIS_HASH;
  if (e.seqNo !== prevSeq + 1) return 'sequence gap (row deleted?)';
  if (e.prevEventHash !== prevHash) return 'prev_event_hash mismatch';
  return null;
}

/** An audit_events row (SELECT *) as the event that was hashed. */
export function chainedEventFromRow(r: {
  seq_no: string | number; action_run_id: string | null; event_type: string; actor_id: string;
  tool_name: string; payload_hash: string; payload_redacted: unknown; metadata: unknown;
  prev_event_hash: string; event_hash: string; hmac_key_id: string; created_at: Date | string;
  hash_version: number;
}): ChainedEvent {
  return {
    seqNo: Number(r.seq_no),
    actionRunId: r.action_run_id,
    eventType: r.event_type,
    actorId: r.actor_id,
    toolName: r.tool_name,
    payloadHash: r.payload_hash,
    payloadRedacted: r.payload_redacted ?? undefined,
    metadata: r.metadata ?? undefined,
    prevEventHash: r.prev_event_hash,
    eventHash: r.event_hash,
    hmacKeyId: r.hmac_key_id,
    createdAt: new Date(r.created_at).toISOString(),
    hashVersion: r.hash_version,
  };
}

/** Creates an incremental verifier that accepts pages of events across multiple feed() calls. */
export function createChainVerifier(keyRing: KeyRing<string>): ChainVerifier {
  let prev: { seqNo: number; eventHash: string } | null = null;
  let total = 0;
  let failure: VerifyResult | null = null;

  return {
    feed(page: ChainedEvent[]): VerifyResult | null {
      if (failure) return failure;
      for (const e of [...page].sort((a, b) => a.seqNo - b.seqNo)) {
        const why = linkProblem(prev, e) ?? eventHashProblem(e, keyRing);
        if (why) {
          failure = { valid: false, brokenAtSeq: e.seqNo, why };
          return failure;
        }
        prev = { seqNo: e.seqNo, eventHash: e.eventHash };
        total++;
      }
      return null;
    },
    finish(): VerifyResult {
      if (failure) return failure;
      return { valid: true, count: total, head: prev?.eventHash ?? GENESIS_HASH };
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
