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
}

export interface StoredReceipt {
  receipt: ApprovalReceipt;
  signature: string;
}
