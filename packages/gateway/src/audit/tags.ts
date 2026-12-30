/**
 * Keyed tags for rows the database login could otherwise pre-occupy
 * (migration 028). The login can insert rows into these tables, but without
 * the gateway's keys it can't compute the tag of a row the gateway is about to
 * write, so a row it inserts first never takes that row's place:
 *
 *  - receipt slot: approval_receipts (decision_seq_no, slot_tag) is unique, and
 *    the gateway looks its receipt up by that pair;
 *  - execution claim: audit_events, one execution_claimed per (run, claim_tag);
 *  - idempotency: action_runs (actor_id, idempotency_key, idem_tag).
 *
 * Each tag is deterministic (every instance computes the same one, before and
 * after audit key rotation) and domain-separated: the input starts with
 * 'pactra:<domain>:v1\0', which no other HMAC under the same keys can start
 * with (event HMACs and redaction HMACs are over JSON; failure-message MACs
 * use their own domain). Parts are length-prefixed.
 */
import { createHmac } from 'node:crypto';
import type { KeyRing } from '../config';

function tag(key: string, domain: string, parts: Array<string | number>): string {
  const h = createHmac('sha256', key).update(`pactra:${domain}:v1\0`, 'utf8');
  for (const p of parts) {
    const s = String(p);
    h.update(`${Buffer.byteLength(s, 'utf8')}:`, 'utf8').update(s, 'utf8');
  }
  return h.digest('hex');
}

/**
 * The receipt slot of a decision event: keyed with the audit key that event
 * was written with (its hmac_key_id). Null if that key is no longer in the
 * ring (then the event can't be verified either).
 */
export function receiptSlotTag(
  auditKeys: KeyRing<string>, ev: { seqNo: number; eventHash: string; hmacKeyId: string },
): string | null {
  const key = auditKeys.keys.get(ev.hmacKeyId);
  return key === undefined ? null : tag(key, 'receipt_slot', [ev.seqNo, ev.eventHash]);
}

/** The execution claim tag of a run: keyed with the audit key of the run's proposed event. */
export function executionClaimTag(auditKeys: KeyRing<string>, runId: string, proposalKeyId: string): string | null {
  const key = auditKeys.keys.get(proposalKeyId);
  return key === undefined ? null : tag(key, 'execution_claim', [runId]);
}

/**
 * The idempotency tag of (actor, key): keyed with REDACTION_HMAC_KEY, which is
 * one key that is not rotated (an audit key would change the tag on rotation
 * and end idempotency for every earlier key). Changing REDACTION_HMAC_KEY ends
 * idempotency for keys used before the change (docs/operations.md).
 */
export function idempotencyTag(redactionKey: string, actorId: string, idempotencyKey: string): string {
  return tag(redactionKey, 'idempotency', [actorId, idempotencyKey]);
}
