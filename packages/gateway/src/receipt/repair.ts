/**
 * Approval receipts: building, storing, and repairing missing ones.
 *
 * A receipt is written right after the approve/reject transaction commits, as
 * a separate step. If the database goes away in between (or the gateway dies),
 * the decision stands but has no receipt. Receipt repair finds such decisions
 * and signs the receipt afterwards.
 *
 * Repair holds the receipt signing key, and the database role it runs as can
 * insert rows into action_runs, audit_events and quorum_votes. So it must never
 * sign what those tables merely say: it signs only a decision it can PROVE from
 * the HMAC-chained audit log (src/audit/chain.ts, verified with the chain's own
 * code), and every refusal is logged as a security error. proveDecision lists
 * the checks; docs/operations.md ("Missing approval receipts") says what they
 * can't detect.
 *
 * A repaired receipt says so inside the signed content (repaired_at). Decisions
 * whose audit event carries no receipt marker (made while signing was off, or
 * before markers existed) are never repaired automatically; an operator can
 * backfill them with the repair-receipts CLI, and those receipts also list the
 * fields that could not be proven (unverified).
 *
 * The automatic repair runs at startup and in every sweeper cycle, on any
 * number of instances at once: the insert is ON CONFLICT DO NOTHING on the
 * correlation_id primary key, so a receipt is stored once. With receipt signing
 * off it does nothing.
 */
import type { Pool } from 'pg';
import type { GatewayConfig, KeyRing } from '../config';
import { CURRENT_HASH_VERSION, type ChainedEvent } from '../audit/chain';
import {
  attempt, ChainProof, loadBindingCutoff, loadRunEvents, metaOf, proveDecisionEvent, proveProposal, refuse,
  requireCorrelation, type ProofCheck, type RunRow,
} from '../audit/proof';
import { ReasonCode } from '../errors/codes';
import { makeAad, rehashStoredPayload } from '../crypto/payload';
import { isUnavailableError } from '../db/pool';
import { logger } from '../logger';
import { signReceipt, type ReceiptKeyPair } from './signer';
import type { ApprovalReceipt, DecisionReceiptMarker, StoredReceipt, UnverifiedReceiptField } from './types';

/** Decisions older than this are not looked at automatically (bounds the scan; covers any realistic outage). */
export const RECEIPT_REPAIR_LOOKBACK_DAYS = 7;
/** Decisions younger than this are left to the normal receipt path, which runs right after the decision. */
export const RECEIPT_REPAIR_MIN_AGE_SECONDS = 120;
/** A decision that could not be processed (not a refusal) is tried again after this long. */
const RETRY_AFTER_ERROR_MS = 10 * 60_000;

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

// ── Proving a decision ───────────────────────────────────────────────────────

/** Everything repair needs from the gateway's configuration. */
export interface RepairContext {
  auditKeys: KeyRing<string>;
  receiptKeys: KeyRing<ReceiptKeyPair>;
  payloadKeys: KeyRing<Buffer>;
  identityMode: 'env' | 'db';
  /** env mode: the one approver identity. */
  approverId: string;
}

/** The repair context, or undefined when receipt signing is off (repair then does nothing). */
export function repairContext(
  config: Pick<GatewayConfig, 'auditHmacKeys' | 'receiptSigningKeys' | 'payloadKeys' | 'identityMode' | 'approverId'>,
): RepairContext | undefined {
  if (!config.receiptSigningKeys) return undefined;
  return {
    auditKeys: config.auditHmacKeys,
    receiptKeys: config.receiptSigningKeys,
    payloadKeys: config.payloadKeys,
    identityMode: config.identityMode,
    approverId: config.approverId,
  };
}

/** The check a decision failed. Each one is a reason not to sign. */
export type RefusalCheck = ProofCheck;

export type ProofResult =
  | { ok: true; receipt: ApprovalReceipt }
  | { ok: false; check: RefusalCheck; detail: string };

/** A decision with no receipt, as the tables describe it. Only a starting point: nothing here is trusted. */
export interface Candidate extends RunRow {
  payload_encrypted: Buffer | null;
  payload_key_id: string | null;
  decision_seq: string;
  decision_at: Date;
  db_now: Date;
}

function markerOf(e: ChainedEvent): DecisionReceiptMarker | null {
  const m = metaOf(e)['receipt'];
  if (typeof m !== 'object' || m === null) return null;
  const r = m as Record<string, unknown>;
  if (typeof r['key_id'] !== 'string') return null;
  if (r['ttl_expires_at'] !== null && typeof r['ttl_expires_at'] !== 'string') return null;
  if (typeof r['quorum_threshold'] !== 'number' || !Number.isInteger(r['quorum_threshold'])) return null;
  return { key_id: r['key_id'], ttl_expires_at: r['ttl_expires_at'], quorum_threshold: r['quorum_threshold'] };
}

const iso = (d: Date | null): string | null => (d ? d.toISOString() : null);

/**
 * Proves one decision from the audit chain (src/audit/proof.ts, the same code
 * the executor uses) and returns the receipt to sign, or the first check it
 * failed. Nothing taken from action_runs is used unless a verified event says
 * the same; quorum_votes rows are not used at all.
 *
 *  1. The decision event: its own HMAC (event_hmac); made after correlation
 *     binding (legacy). Its neighbours in the chain only raise alerts.
 *  2. The run's one verified 'proposed' event; the row's proposer, idempotency
 *     key, tool, payload hash, catalog version, correlation_id, TTL and quorum
 *     threshold match it (proposed_event, tool_name, ..., correlation_id, ttl,
 *     quorum_threshold). Every bound event of the run names the row's correlation_id.
 *  3. The decision itself, its votes and its approvers (proveDecisionEvent:
 *     decision, quorum_votes, self_approval, approver_not_allowed, ttl).
 *  4. Where the ciphertext is still stored, it decrypts (bound to the proven
 *     proposer, idempotency key, tool and catalog) to that payload hash (payload_ciphertext).
 *  5. The receipt marker in the decision event (marker): proves signing was on.
 *     Without it (operator backfill only) the receipt is still fully proven
 *     when the proposal is bound; a legacy proposal's TTL and quorum threshold
 *     are then listed as unverified.
 */
export async function proveDecision(
  pool: Pool, ctx: RepairContext, cand: Candidate, opts: { allowUnmarked: boolean },
): Promise<ProofResult> {
  const r = await attempt(() => prove(pool, ctx, cand, opts));
  return r.ok ? { ok: true, receipt: r.value } : r;
}

async function prove(pool: Pool, ctx: RepairContext, cand: Candidate, opts: { allowUnmarked: boolean }): Promise<ApprovalReceipt> {
  const chain = new ChainProof(pool, ctx.auditKeys, { step: 'receipt_repair', runId: cand.id });
  const cutoff = await loadBindingCutoff(pool);
  const all = await loadRunEvents(pool, cand.id);

  // 1. The decision event.
  const decisionSeq = Number(cand.decision_seq);
  const d = all.find(e => e.seqNo === decisionSeq);
  if (!d || d.actionRunId !== cand.id) refuse('decision', `no decision event #${decisionSeq} for this run`);
  chain.require([d]);
  if (d.seqNo <= cutoff) refuse('legacy', `the decision (audit event #${d.seqNo}) predates correlation binding (migration 026)`);

  // 2. The proposal, and the correlation_id of every bound event.
  const verified = chain.keepValid(all);
  const proposal = proveProposal(cand, verified, cutoff);
  requireCorrelation(verified, cand.correlation_id, cutoff);

  // 3. The decision, votes and approvers.
  const decided = await proveDecisionEvent(pool, chain, ctx, proposal, verified, d, cutoff);

  // 4. The stored payload, while it still exists.
  if (cand.payload_encrypted) {
    let rehashed: string | null = null;
    try {
      rehashed = rehashStoredPayload(
        ctx.payloadKeys, cand.payload_key_id ?? ctx.payloadKeys.activeKeyId, cand.payload_encrypted,
        makeAad(proposal.actorId, proposal.idempotencyKey, proposal.toolName, proposal.catalogVersion),
        proposal.toolName, proposal.catalogVersion,
      );
    } catch { /* refused below */ }
    if (rehashed !== proposal.payloadHash) refuse('payload_ciphertext', 'the stored ciphertext does not decrypt to the proposed payload');
  }

  // 5. Marker: TTL and quorum threshold.
  const marker = markerOf(d);
  let unverified: UnverifiedReceiptField[] | undefined;
  if (marker) {
    if (marker.ttl_expires_at !== iso(proposal.ttlExpiresAt)) refuse('ttl', 'the run TTL differs from the one recorded in the decision event');
    if (marker.quorum_threshold !== proposal.quorumThreshold) refuse('quorum_threshold', 'the run quorum threshold differs from the one recorded in the decision event');
  } else {
    if (!opts.allowUnmarked) refuse('marker', 'the decision event has no receipt marker (receipt signing was off, or the decision predates markers)');
    if (proposal.legacy) {
      unverified = ['quorum_threshold', 'ttl_expires_at'];
      if (proposal.riskTier !== 3 && proposal.quorumThreshold !== 1) refuse('quorum_threshold', 'only tier-3 runs can have a quorum');
    }
  }

  const receipt = buildReceipt({
    correlationId: proposal.correlationId,
    toolName: proposal.toolName,
    catalogVersion: proposal.catalogVersion,
    payloadHash: proposal.payloadHash,
    ttlExpiresAt: proposal.ttlExpiresAt,
    quorumThreshold: proposal.quorumThreshold,
    decision: decided.decision,
    approverId: decided.approverId,
    event: { seqNo: d.seqNo, eventHash: d.eventHash, createdAt: new Date(d.createdAt) },
    // Vote order as recorded in the chain.
    ...(proposal.quorumThreshold > 1 ? { approverIds: decided.approverIds } : {}),
  }, ctx.receiptKeys.activeKeyId);
  return { ...receipt, repaired_at: cand.db_now.toISOString(), ...(unverified ? { unverified } : {}) };
}

// ── Finding candidates ───────────────────────────────────────────────────────

export interface CandidateQuery {
  /** Decision time window (DB time). since null = the last RECEIPT_REPAIR_LOOKBACK_DAYS days. */
  since: Date | null;
  until: Date | null;
  /** Include decisions without a receipt marker (operator backfill only). */
  includeUnmarked: boolean;
  /** Correlation IDs to leave out. */
  skip: string[];
  /** Keyset cursor: only decisions after this one. */
  after: { decidedAt: Date; id: string } | null;
  limit: number;
  /** Tests only: default RECEIPT_REPAIR_MIN_AGE_SECONDS. */
  minAgeSeconds?: number;
}

/**
 * Decisions with no receipt that a receipt could be signed for, oldest first.
 * Never fresher than RECEIPT_REPAIR_MIN_AGE_SECONDS: those are the normal path's.
 */
export async function findCandidates(pool: Pool, q: CandidateQuery): Promise<Candidate[]> {
  const { rows } = await pool.query<Candidate>(
    `SELECT ar.id, ar.correlation_id, ar.actor_id, ar.idempotency_key, ar.tool_name, ar.catalog_version,
            ar.action_class, ar.risk_tier, ar.payload_hash, ar.payload_encrypted, ar.payload_key_id, ar.ttl_expires_at, ar.quorum_threshold,
            ev.seq_no AS decision_seq, ev.created_at AS decision_at, clock_timestamp() AS db_now
       FROM action_runs ar
       CROSS JOIN LATERAL (
         SELECT seq_no, created_at, metadata, event_type
           FROM audit_events
          WHERE action_run_id = ar.id AND event_type IN ('approved', 'rejected')
          ORDER BY seq_no DESC
          LIMIT 1
       ) ev
      WHERE (ar.approved_by IS NOT NULL OR ar.current_state = 'rejected')
        AND ev.created_at >= COALESCE($1::timestamptz, clock_timestamp() - make_interval(days => $2))
        AND ev.created_at <  LEAST(COALESCE($3::timestamptz, 'infinity'::timestamptz),
                                   clock_timestamp() - make_interval(secs => $4))
        AND NOT EXISTS (SELECT 1 FROM approval_receipts r WHERE r.correlation_id = ar.correlation_id)
        AND (ev.event_type = 'approved' OR ev.metadata->>'reason' = $5)
        AND ($6::boolean OR ev.metadata ? 'receipt')
        AND NOT (ar.correlation_id::text = ANY($7::text[]))
        AND ($8::timestamptz IS NULL OR (ev.created_at, ar.id::text) > ($8::timestamptz, $9::text))
        -- Decisions from before correlation binding (migration 026) can't be proven: not candidates.
        AND ev.seq_no > (SELECT seq_no FROM audit_binding_cutoff WHERE id = 1)
      ORDER BY ev.created_at, ar.id::text
      LIMIT $10`,
    [q.since, RECEIPT_REPAIR_LOOKBACK_DAYS, q.until, q.minAgeSeconds ?? RECEIPT_REPAIR_MIN_AGE_SECONDS, ReasonCode.REJECTED_BY_APPROVER,
      q.includeUnmarked, q.skip, q.after?.decidedAt ?? null, q.after?.id ?? null, q.limit],
  );
  return rows.map(r => ({ ...r, quorum_threshold: Number(r.quorum_threshold), risk_tier: Number(r.risk_tier) }));
}

// ── Automatic repair (startup and sweeper) ───────────────────────────────────

/** Per process: refusals are logged once and not retried; errors are retried after a while. */
const refused = new Set<string>();
const retryAt = new Map<string, number>();

/** Test-only: forget refusals and errors seen by this process. */
export function resetRepairMemory_TEST_ONLY(): void { refused.clear(); retryAt.clear(); }

/** What one repair call did. */
export interface RepairStats {
  /** Decisions looked at (at most batchSize; fewer means there were no more). */
  examined: number;
  /** Receipts this call stored (another instance may store the rest). */
  stored: number;
}

/**
 * Signs the missing receipts of recent, marked decisions, up to batchSize per
 * call.
 * A decision that fails a check is refused (security error, logged once) and
 * one that can't be processed is skipped for a while; neither holds up the
 * others. Rethrows only when the database is unavailable.
 */
export async function repairMissingReceipts(
  pool: Pool,
  ctx: RepairContext | undefined,
  batchSize: number,
  /** Tests only. */
  opts: { minAgeSeconds?: number } = {},
): Promise<RepairStats> {
  if (!ctx) return { examined: 0, stored: 0 };
  const now = performance.now();
  for (const [id, at] of retryAt) if (at <= now) retryAt.delete(id);

  const candidates = await findCandidates(pool, {
    since: null, until: null, includeUnmarked: false,
    skip: [...refused, ...retryAt.keys()], after: null, limit: batchSize,
    ...(opts.minAgeSeconds !== undefined ? { minAgeSeconds: opts.minAgeSeconds } : {}),
  });
  let stored = 0;
  for (const c of candidates) {
    try {
      const proof = await proveDecision(pool, ctx, c, { allowUnmarked: false });
      if (!proof.ok) {
        refused.add(c.correlation_id);
        logger.error({ step: 'receipt_repair_refused', security: true, correlationId: c.correlation_id, check: proof.check, detail: proof.detail },
          'receipt repair refused: the decision could not be proven from the audit log; no receipt signed');
        continue;
      }
      if (await insertReceipt(pool, signReceipt(proof.receipt, ctx.receiptKeys))) {
        stored++;
        logger.info({ step: 'receipt_repaired', correlationId: c.correlation_id }, 'missing approval receipt created');
      }
    } catch (err) {
      if (isUnavailableError(err)) throw err;
      retryAt.set(c.correlation_id, now + RETRY_AFTER_ERROR_MS);
      logger.error({ step: 'receipt_repair_failed', correlationId: c.correlation_id, err },
        'receipt repair: could not process a decision; skipping it for now');
    }
  }
  return { examined: candidates.length, stored };
}
