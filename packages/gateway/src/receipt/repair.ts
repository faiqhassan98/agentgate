/**
 * Approval receipts: building, storing, and repairing missing ones.
 *
 * A receipt is written right after the approve/reject transaction commits, as
 * a separate step. If the database goes away in between (or the gateway dies),
 * the decision stands but has no receipt. repairMissingReceipts finds such
 * decisions and creates the receipt from what was recorded: the decision's
 * audit event, the run, and (quorum runs) the votes. It runs at startup and in
 * every sweeper cycle, on any number of instances at once: the insert is
 * ON CONFLICT DO NOTHING on the correlation_id primary key, so a receipt is
 * stored once.
 *
 * It never invents a decision: only an 'approved' event, or a 'rejected' event
 * whose reason is REJECTED_BY_APPROVER, produces a receipt, which are exactly
 * the decisions the normal path writes receipts for. (A rejection caused by a
 * payload hash mismatch gets none, on either path.) With receipt signing off
 * it does nothing.
 */
import type { Pool } from 'pg';
import type { KeyRing } from '../config';
import { CURRENT_HASH_VERSION } from '../audit/chain';
import { ReasonCode } from '../errors/codes';
import { signReceipt, type ReceiptKeyPair } from './signer';
import type { ApprovalReceipt, StoredReceipt } from './types';

/** Decisions older than this are not looked at (bounds the scan; covers any realistic outage). */
export const RECEIPT_REPAIR_LOOKBACK_DAYS = 7;

export interface ReceiptSource {
  correlationId: string;
  toolName: string;
  catalogVersion: string | null;
  payloadHash: string;
  ttlExpiresAt: Date | null;
  quorumThreshold: number;
  decision: 'approved' | 'rejected';
  /** The decision event's actor: the approver (quorum: the one who completed it). */
  approverId: string;
  event: { seqNo: number; eventHash: string; createdAt: Date };
  /** Quorum runs only: every approver, in vote order. */
  approverIds?: string[];
}

/** The receipt for a recorded decision. The one place its fields are chosen. */
export function buildReceipt(src: ReceiptSource, activeKeyId: string): ApprovalReceipt {
  return {
    v: 1,
    correlation_id: src.correlationId,
    tool_name: src.toolName,
    catalog_version: src.catalogVersion,
    binding_hash: src.payloadHash,
    decision: src.decision,
    approver_id: src.approverId,
    decided_at: new Date(src.event.createdAt).toISOString(),
    ttl_expires_at: src.ttlExpiresAt ? src.ttlExpiresAt.toISOString() : null,
    audit_seq_no: src.event.seqNo,
    audit_event_hash: src.event.eventHash,
    hash_version: CURRENT_HASH_VERSION,
    key_id: activeKeyId,
    ...(src.quorumThreshold > 1 ? { approver_ids: src.approverIds, quorum_threshold: src.quorumThreshold } : {}),
  };
}

export async function fetchApproverIds(pool: Pool, runId: string): Promise<string[]> {
  const { rows } = await pool.query<{ approver_id: string }>(
    `SELECT approver_id FROM quorum_votes WHERE action_run_id = $1 ORDER BY voted_at ASC`,
    [runId],
  );
  return rows.map(r => r.approver_id);
}

/** Stores a signed receipt once. Returns false if the run already had one. */
export async function insertReceipt(pool: Pool, stored: StoredReceipt): Promise<boolean> {
  const { rowCount } = await pool.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id)
     VALUES ($1, $2, $3::jsonb, $4, $5)
     ON CONFLICT DO NOTHING`,
    [stored.receipt.correlation_id, stored.receipt.decision, JSON.stringify(stored.receipt), stored.signature, stored.receipt.key_id],
  );
  return rowCount === 1;
}

interface MissingRow {
  id: string;
  correlation_id: string;
  tool_name: string;
  catalog_version: string | null;
  payload_hash: string;
  ttl_expires_at: Date | null;
  quorum_threshold: number;
  event_type: 'approved' | 'rejected';
  actor_id: string;
  seq_no: string;
  event_hash: string;
  created_at: Date;
}

/**
 * Creates the receipts missing for recent decisions, up to batchSize per call.
 * Returns how many this call stored (another instance may store the rest).
 */
export async function repairMissingReceipts(
  pool: Pool,
  keys: KeyRing<ReceiptKeyPair> | undefined,
  batchSize: number,
): Promise<number> {
  if (!keys) return 0;

  // Only runs that went through a decision: approved_by is set by the approve
  // transition and kept afterwards; 'rejected' is terminal.
  const { rows } = await pool.query<MissingRow>(
    `SELECT ar.id, ar.correlation_id, ar.tool_name, ar.catalog_version, ar.payload_hash,
            ar.ttl_expires_at, ar.quorum_threshold,
            ev.event_type, ev.actor_id, ev.seq_no, ev.event_hash, ev.created_at
       FROM action_runs ar
       CROSS JOIN LATERAL (
         SELECT event_type, actor_id, seq_no, event_hash, created_at, metadata
           FROM audit_events
          WHERE action_run_id = ar.id AND event_type IN ('approved', 'rejected')
          ORDER BY seq_no DESC
          LIMIT 1
       ) ev
      WHERE (ar.approved_by IS NOT NULL OR ar.current_state = 'rejected')
        AND ar.created_at >= clock_timestamp() - make_interval(days => $1)
        AND NOT EXISTS (SELECT 1 FROM approval_receipts r WHERE r.correlation_id = ar.correlation_id)
        AND (ev.event_type = 'approved' OR ev.metadata->>'reason' = $2)
      ORDER BY ar.created_at, ar.id
      LIMIT $3`,
    [RECEIPT_REPAIR_LOOKBACK_DAYS, ReasonCode.REJECTED_BY_APPROVER, batchSize],
  );

  let stored = 0;
  for (const r of rows) {
    const quorumThreshold = Number(r.quorum_threshold);
    const receipt = buildReceipt({
      correlationId: r.correlation_id,
      toolName: r.tool_name,
      catalogVersion: r.catalog_version,
      payloadHash: r.payload_hash,
      ttlExpiresAt: r.ttl_expires_at,
      quorumThreshold,
      decision: r.event_type,
      approverId: r.actor_id,
      event: { seqNo: Number(r.seq_no), eventHash: r.event_hash, createdAt: r.created_at },
      ...(quorumThreshold > 1 ? { approverIds: await fetchApproverIds(pool, r.id) } : {}),
    }, keys.activeKeyId);
    if (await insertReceipt(pool, signReceipt(receipt, keys))) stored++;
  }
  return stored;
}
