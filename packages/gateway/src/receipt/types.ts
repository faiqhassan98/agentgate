export interface ApprovalReceipt {
  v: 1;
  correlation_id: string;
  tool_name: string;
  catalog_version: string | null;
  binding_hash: string;
  decision: 'approved' | 'rejected';
  /** For single-approver runs: the approver. For quorum runs: the completing (threshold-crossing) approver. */
  approver_id: string;
  decided_at: string;
  ttl_expires_at: string | null;
  audit_seq_no: number;
  audit_event_hash: string;
  hash_version: number;
  key_id: string;
  /** Quorum runs only: all approver IDs in vote order (completing approver is included). */
  approver_ids?: string[];
  /** Quorum runs only: required number of distinct approvers. */
  quorum_threshold?: number;
  /**
   * Set only on a receipt created by receipt repair (src/receipt/repair.ts),
   * not at decision time: when repair signed it. Normal receipts never have it.
   */
  repaired_at?: string;
  /**
   * Set only on a repaired receipt for a decision whose audit event carries no
   * receipt marker (an operator backfill): the receipt fields that no
   * HMAC-chained audit event records, so they were copied from the run's row
   * and are not proven: ['quorum_threshold', 'ttl_expires_at']. A backfill of
   * a decision from before correlation binding (migration 026; repair-receipts
   * --include-legacy) also lists 'correlation_id': its audit events don't name
   * the run's correlation_id, so that was taken from the run's row.
   */
  unverified?: UnverifiedReceiptField[];
}

/** Receipt fields a backfilled receipt may carry without proof. */
export type UnverifiedReceiptField = 'correlation_id' | 'quorum_threshold' | 'ttl_expires_at';

/**
 * Written into the metadata of every approved/rejected audit event made while
 * receipt signing is on (so it is covered by the event's HMAC). It proves
 * signing was on for that decision, and records the two receipt fields that
 * no other chained event holds.
 */
export interface DecisionReceiptMarker {
  key_id: string;
  ttl_expires_at: string | null;
  quorum_threshold: number;
}

export interface StoredReceipt {
  receipt: ApprovalReceipt;
  signature: string;
}
