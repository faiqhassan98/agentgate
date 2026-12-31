/**
 * What each audit event type does to the run index (src/runIndex). Only events
 * with a valid HMAC count; a junk event of any type changes nothing.
 *
 *  - adds:    'proposed' (and only if it is the run's first proposed event, so
 *             the run is genuine: src/audit/proposals.ts);
 *  - updates: every other state change, to the state hint;
 *  - removes: the finishing events. outcome_unknown is not one: late results
 *             still arrive for it (executed or failed), and GET
 *             /runs?state=outcome_unknown is served from the index;
 *  - ignores: everything else (no state change).
 *
 * Typed over AuditEventType, so a new event type doesn't compile until it is
 * classified here (and test/runIndex.test.ts checks the list).
 */
import type { AuditEventType } from '../audit/chain';

/** The state hints the index keeps ('other': a row state no consumer selects, e.g. a finished one). */
export type HintState = 'proposed' | 'pending_approval' | 'approved' | 'executing' | 'outcome_unknown' | 'other';

export type IndexAction =
  | { kind: 'adds' }
  | { kind: 'updates'; state: HintState; claimed?: true }
  | { kind: 'removes' }
  | { kind: 'ignores' };

export const INDEX_EVENT_ACTIONS: Readonly<Record<AuditEventType, IndexAction>> = {
  proposed: { kind: 'adds' },

  escalated: { kind: 'updates', state: 'pending_approval' },
  approved: { kind: 'updates', state: 'approved' },
  executing: { kind: 'updates', state: 'executing' },
  execution_claimed: { kind: 'updates', state: 'executing', claimed: true },
  outcome_unknown: { kind: 'updates', state: 'outcome_unknown' },

  executed: { kind: 'removes' },
  failed: { kind: 'removes' },
  blocked: { kind: 'removes' },
  rejected: { kind: 'removes' },
  expired: { kind: 'removes' },

  // No state change.
  approval_hash_mismatch: { kind: 'ignores' }, // a refused approval (the rejection is its own event)
  quorum_vote: { kind: 'ignores' },            // the run stays pending until the approval event
  detail_viewed: { kind: 'ignores' },
  evidence_exported: { kind: 'ignores' },
  receipt_write_failed: { kind: 'ignores' },
  idempotency_mismatch: { kind: 'ignores' },
  idempotency_mismatch_capped: { kind: 'ignores' },
  identity_created: { kind: 'ignores' },
  identity_rotated: { kind: 'ignores' },
  identity_committed: { kind: 'ignores' },
  identity_disabled: { kind: 'ignores' },
  circuit_tripped: { kind: 'ignores' },
};

const IGNORE: IndexAction = { kind: 'ignores' };

export function indexActionFor(eventType: string): IndexAction {
  return Object.prototype.hasOwnProperty.call(INDEX_EVENT_ACTIONS, eventType)
    ? INDEX_EVENT_ACTIONS[eventType as AuditEventType]
    : IGNORE;
}

/** The event types the follower reads (the rest change nothing). */
export const STATE_CHANGING_TYPES: string[] = (Object.keys(INDEX_EVENT_ACTIONS) as AuditEventType[])
  .filter(t => INDEX_EVENT_ACTIONS[t].kind !== 'ignores');

/** The event types that remove a run (the reconcile pass looks for them). */
export const FINISHING_TYPES: string[] = (Object.keys(INDEX_EVENT_ACTIONS) as AuditEventType[])
  .filter(t => INDEX_EVENT_ACTIONS[t].kind === 'removes');
