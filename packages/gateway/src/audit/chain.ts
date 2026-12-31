import { canonicalize, hmacCanonical, hmacHex } from './canonical';
import type { KeyRing } from '../config';
import { SafeMessageError } from '../logging/safeError';
import { AUDIT_EVENT_MAX_BYTES } from '../db/sizeLimits';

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
  | 'quorum_vote'
  | 'execution_claimed'
  | 'circuit_tripped';

/** Sorted array for parity tests (DB constraint vs TypeScript union). */
export const AUDIT_EVENT_TYPES: readonly AuditEventType[] = [
  'approval_hash_mismatch',
  'approved',
  'blocked',
  'circuit_tripped',
  'detail_viewed',
  'escalated',
  'evidence_exported',
  'executed',
  'execution_claimed',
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

interface AuditEventFields {
  eventType: string;
  actorId: string;
  toolName: string;
  payloadHash: string;
  payloadRedacted?: unknown;
  metadata?: unknown;
}

/**
 * An event to append. A run's event names the run twice: by id (action_run_id)
 * and by correlation_id, which chainEvent writes into the HMAC'd metadata. A
 * run row deleted and re-inserted under another correlation_id then no longer
 * matches its own events (receipt repair and the executor check this).
 */
export type AuditEventInput = AuditEventFields & (
  | { actionRunId: string; correlationId: string }
  /** No run: identity_created / identity_rotated / identity_committed / identity_disabled, circuit_tripped. */
  | { actionRunId: null; correlationId?: undefined }
);

export interface ChainedEvent extends AuditEventFields {
  /** null only for events that belong to no run (identity events, circuit_tripped). */
  actionRunId: string | null;
  seqNo: number;
  prevEventHash: string;
  eventHash: string;
  hmacKeyId: string;
  createdAt: string; // ISO-8601, fixed before hashing
  hashVersion: number;
  /**
   * Set only by chainedEventFromRow, for a stored row that can't be read as an
   * event (a time JavaScript can't represent, a seq_no beyond 2^53 - 1, ...).
   * Such an event is never verified (eventHashProblem returns this).
   */
  unreadable?: string;
}

/** Exactly the fields covered by the HMAC. Same function for writing and verifying. */
function hashedFields(e: Omit<ChainedEvent, 'eventHash'>): Record<string, unknown> {
  return {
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
  };
}

/** The canonical text of those fields. */
export function hashedContent(e: Omit<ChainedEvent, 'eventHash'>): string {
  return canonicalize(hashedFields(e));
}

export function chainEvent(
  input: AuditEventInput,
  head: { seqNo: number; eventHash: string },
  keyRing: KeyRing<string>,
  now: Date,
): ChainedEvent {
  const key = keyRing.keys.get(keyRing.activeKeyId);
  if (!key) throw new SafeMessageError('audit key ring: the active key ID is not in the key ring', { keyId: keyRing.activeKeyId });
  const { correlationId, ...fields } = input;
  let metadata = fields.metadata;
  if (fields.actionRunId !== null) {
    // Runtime guard as well as the type: an unbound run event must never be written.
    if (typeof correlationId !== 'string' || correlationId === '') {
      throw new SafeMessageError('audit event for a run without its correlation_id', { eventType: fields.eventType });
    }
    const m = metadata ?? {};
    if (typeof m !== 'object' || m === null || Array.isArray(m)) {
      throw new SafeMessageError('audit event metadata must be an object', { eventType: fields.eventType });
    }
    // Placed last: nothing else in the metadata can override it.
    metadata = { ...(m as Record<string, unknown>), correlation_id: correlationId };
  }
  const base = {
    ...fields,
    metadata,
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
  // Total: whatever a stored row holds, this returns a reason, never throws.
  if (e.unreadable !== undefined) return e.unreadable;
  if (e.hashVersion !== 1) return `unknown hash_version ${String(e.hashVersion).slice(0, 20)}`;
  const key = typeof e.hmacKeyId === 'string' ? keyRing.keys.get(e.hmacKeyId) : undefined;
  if (!key) return 'unknown hmac_key_id';
  const { eventHash, unreadable: _u, ...rest } = e;
  let hash: string;
  try {
    hash = hmacCanonical(key, hashedFields(rest));
  } catch {
    return 'the event cannot be canonicalized (non-finite number, too deep, or unsupported value)';
  }
  if (typeof eventHash !== 'string' || hash !== eventHash) return 'event_hash mismatch (row altered)';
  return null;
}

/**
 * Why e does not follow prev in the chain, or null if it does. prev is the
 * event just before it (null = e is the first event, after the genesis hash).
 */
export function linkProblem(prev: { seqNo: number; eventHash: string } | null, e: Pick<ChainedEvent, 'seqNo' | 'prevEventHash'>): string | null {
  const prevSeq = prev?.seqNo ?? 0;
  const prevHash = prev?.eventHash ?? GENESIS_HASH;
  if (e.seqNo !== prevSeq + 1) return 'sequence gap (row deleted?)';
  if (e.prevEventHash !== prevHash) return 'prev_event_hash mismatch';
  return null;
}

/**
 * A timestamp from node-postgres as ISO-8601, or null if JavaScript can't
 * represent it: 'infinity' and '-infinity' arrive as numbers, times past the
 * Date range as an Invalid Date. Never throws.
 */
export function isoOrNull(v: unknown): string | null {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.toISOString();
  if (typeof v === 'string') {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : new Date(t).toISOString();
  }
  return null;
}

/** Placeholder createdAt of an unreadable row (never hashed: the row is never verified). */
export const UNREADABLE_TIME = 'unreadable';

/**
 * An audit_events row (SELECT *) as the event that was hashed. Total: a row
 * with a value that can't be read (see isoOrNull, or a seq_no outside the
 * safe-integer range) comes back with `unreadable` set and never verifies.
 * Other junk (non-finite numbers or deep nesting in jsonb, odd key IDs or hash
 * versions) is caught by eventHashProblem.
 */
export function chainedEventFromRow(r: {
  seq_no: string | number; action_run_id: string | null; event_type: string; actor_id: string;
  tool_name: string; payload_hash: string; payload_redacted: unknown; metadata: unknown;
  prev_event_hash: string; event_hash: string; hmac_key_id: string; created_at: Date | string;
  hash_version: number;
  /** Migration 032 (eventColumns): over AUDIT_EVENT_MAX_BYTES, the variable columns were not read. */
  byte_size?: string | number | null;
}): ChainedEvent {
  const problems: string[] = [];
  if (r.byte_size !== undefined && r.byte_size !== null && Number(r.byte_size) > AUDIT_EVENT_MAX_BYTES) {
    problems.push(`the event is larger than the audit event size limit (${AUDIT_EVENT_MAX_BYTES} bytes, migration 032): not loaded`);
  }
  const seqNo = Number(r.seq_no);
  if (!Number.isSafeInteger(seqNo)) problems.push('seq_no is outside the safe integer range');
  const createdAt = isoOrNull(r.created_at);
  if (createdAt === null) problems.push('created_at is not a representable time');
  return {
    seqNo: Number.isFinite(seqNo) ? seqNo : -1,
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
    createdAt: createdAt ?? UNREADABLE_TIME,
    hashVersion: r.hash_version,
    ...(problems.length > 0 ? { unreadable: problems.join('; ') } : {}),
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
