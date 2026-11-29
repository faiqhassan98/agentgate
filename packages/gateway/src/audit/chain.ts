import { canonicalize, hmacHex } from './canonical';

export const GENESIS_HASH = '0'.repeat(64);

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
  createdAt: string; // ISO-8601, fixed before hashing
}

/** Exactly the fields covered by the HMAC. Same function for writing and verifying. */
export function hashedContent(e: Omit<ChainedEvent, 'eventHash'>): string {
  return canonicalize({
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
  });
}

export function chainEvent(
  input: AuditEventInput,
  head: { seqNo: number; eventHash: string },
  key: string,
  now: Date,
): ChainedEvent {
  const base = { ...input, seqNo: head.seqNo + 1, prevEventHash: head.eventHash, createdAt: now.toISOString() };
  return { ...base, eventHash: hmacHex(key, hashedContent(base)) };
}

export type VerifyResult = { valid: true; count: number; head: string } | { valid: false; brokenAtSeq: number; why: string };

/** Walks the chain by prev-hash linkage, in seq order. */
export function verifyChain(events: ChainedEvent[], key: string): VerifyResult {
  let prev = GENESIS_HASH;
  let prevSeq = 0;
  for (const e of [...events].sort((a, b) => a.seqNo - b.seqNo)) {
    if (e.seqNo !== prevSeq + 1) return { valid: false, brokenAtSeq: e.seqNo, why: 'sequence gap (row deleted?)' };
    if (e.prevEventHash !== prev) return { valid: false, brokenAtSeq: e.seqNo, why: 'prev_event_hash mismatch' };
    const { eventHash, ...rest } = e;
    if (hmacHex(key, hashedContent(rest)) !== eventHash) return { valid: false, brokenAtSeq: e.seqNo, why: 'event_hash mismatch (row altered)' };
    prev = eventHash;
    prevSeq = e.seqNo;
  }
  return { valid: true, count: events.length, head: prev };
}
