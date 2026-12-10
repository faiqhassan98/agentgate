import { canonicalize, hmacHex } from './canonical';
import type { KeyRing } from '../config';

export const GENESIS_HASH = '0'.repeat(64);

/** Increment when the hashedContent canonical form changes. */
export const CURRENT_HASH_VERSION = 1;

export interface AuditEventInput {
  actionRunId: string;
  eventType: string;
  actorId: string;
  toolName: string;
  payloadHash: string;
  payloadRedacted?: unknown;
  metadata?: Record<string, unknown>;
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
  if (!key) throw new Error(`audit key ring: active key ID '${keyRing.activeKeyId}' not found`);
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

/** Walks the chain by prev-hash linkage, in seq order. */
export function verifyChain(events: ChainedEvent[], keyRing: KeyRing<string>): VerifyResult {
  let prev = GENESIS_HASH;
  let prevSeq = 0;
  for (const e of [...events].sort((a, b) => a.seqNo - b.seqNo)) {
    if (e.seqNo !== prevSeq + 1) return { valid: false, brokenAtSeq: e.seqNo, why: 'sequence gap (row deleted?)' };
    if (e.prevEventHash !== prev) return { valid: false, brokenAtSeq: e.seqNo, why: 'prev_event_hash mismatch' };
    // Fail closed on any hash_version the code does not recognise.
    if (e.hashVersion !== 1) return { valid: false, brokenAtSeq: e.seqNo, why: `unknown hash_version ${e.hashVersion}` };
    const key = keyRing.keys.get(e.hmacKeyId);
    if (!key) return { valid: false, brokenAtSeq: e.seqNo, why: `unknown hmac_key_id '${e.hmacKeyId}'` };
    const { eventHash, ...rest } = e;
    if (hmacHex(key, hashedContent(rest)) !== eventHash) return { valid: false, brokenAtSeq: e.seqNo, why: 'event_hash mismatch (row altered)' };
    prev = eventHash;
    prevSeq = e.seqNo;
  }
  return { valid: true, count: events.length, head: prev };
}
