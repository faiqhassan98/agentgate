import type { ReasonCode } from '../errors/codes';
import type { State } from '../state-machine/machine';
import type { StoredReceipt } from '../receipt/types';

// ---- ActionService --------------------------------------------------------

export interface ProposeInput {
  actorId: string;
  idempotencyKey: string;
  toolName: string;
  payload: Record<string, unknown>;
  advisorySignal?: { confidence: number };
}

export type ProposeResult =
  | { kind: 'pending_approval'; correlationId: string; ttlExpiresAt: Date }
  | { kind: 'blocked'; correlationId: string; reason: ReasonCode }
  | { kind: 'auto'; state: State; correlationId: string }
  | { kind: 'idempotent'; status: State; correlationId: string; ttlExpiresAt?: Date }
  | { kind: 'idempotent_mismatch' }
  | { kind: 'idempotent_mismatch_capped' }
  /** The run already stored under this key can't be proven from its audit events (AUDIT_PROOF_FAILED). */
  | { kind: 'idempotent_unverified' }
  | { kind: 'conflict'; reason: ReasonCode }
  | { kind: 'tool_not_found' }
  | { kind: 'payload_invalid' }
  | { kind: 'payload_too_large' }
  | { kind: 'rate_limited' };

// ---- ApprovalService ------------------------------------------------------

export interface GetStatusInput {
  actorId: string;
  correlationId: string;
}

export type GetStatusResult =
  | { kind: 'found'; status: string; correlationId: string; ttlExpiresAt: Date | null; approved: boolean; quorumThreshold?: number; votesSoFar?: number }
  | { kind: 'not_found' }
  /** The run can't be proven from its HMAC-verified audit events (AUDIT_PROOF_FAILED). */
  | { kind: 'unverified' };

export interface GetDetailInput {
  correlationId: string;
  approverId: string;
}

export type GetDetailResult =
  | { kind: 'found'; payload: unknown; bindingHash: string; catalogVersion: string | null; toolName: string; actionClass: string; actorId: string; ttlExpiresAt: Date | null; quorumThreshold?: number; votesSoFar?: number; votedApproverIds?: string[]; hasVoted?: boolean }
  | { kind: 'not_found' }
  | { kind: 'integrity_failed' }
  | { kind: 'decrypt_error' }
  | { kind: 'audit_error' }
  /** The run can't be proven, or its row disagrees with its audit events (AUDIT_PROOF_FAILED). */
  | { kind: 'unverified' };

export interface ApproveInput {
  approverId: string;
  correlationId: string;
  bindingHash: string;
  via?: 'ui' | 'slack';
}

export type ApproveResult =
  | { kind: 'approved' }
  | { kind: 'vote_recorded'; votesSoFar: number; quorumThreshold: number }
  | { kind: 'duplicate_vote' }
  | { kind: 'self_approval_forbidden' }
  | { kind: 'approval_expired' }
  | { kind: 'payload_hash_mismatch' }
  | { kind: 'conflict'; reason: ReasonCode }
  | { kind: 'not_found' }
  | { kind: 'integrity_failed' }
  | { kind: 'catalog_changed' }
  | { kind: 'outcome_unknown' }
  /** The run can't be proven, or its row disagrees with its audit events (AUDIT_PROOF_FAILED): nothing decided. */
  | { kind: 'unverified' };

export interface RejectInput {
  approverId: string;
  correlationId: string;
  via?: 'ui' | 'slack';
  rejectionNote?: string;
}

export type RejectResult =
  | { kind: 'rejected' }
  | { kind: 'conflict'; reason: ReasonCode }
  | { kind: 'not_found' }
  /** The run can't be proven, or its row disagrees with its audit events (AUDIT_PROOF_FAILED): nothing decided. */
  | { kind: 'unverified' };

// ---- Agent run result ---------------------------------------------------------

export type GetRunResultResult =
  | {
      kind: 'found';
      state: string;
      reasonCode?: string;
      rejectionNote?: string;
      receipt?: StoredReceipt;
      /** Stored receipts exist for the decision, but none has a valid signature (RECEIPT_INVALID). */
      receiptInvalid?: true;
      /** Raw tool output; only for executed runs, only to the owning agent, only until it expires. */
      output?: unknown;
      outputUnavailable?: 'expired' | 'too_large' | 'not_stored';
      failure?: { statusCode?: number; message: string };
    }
  | { kind: 'not_found' }
  /** The run can't be proven from its HMAC-verified audit events (AUDIT_PROOF_FAILED). */
  | { kind: 'unverified' };
