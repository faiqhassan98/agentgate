export interface ApprovalReceipt {
  v: 1;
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
}

export interface StoredReceipt {
  receipt: ApprovalReceipt;
  signature: string;
}
