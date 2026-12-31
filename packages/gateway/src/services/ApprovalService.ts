import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '../config';
import { logger } from '../logger';
import { decryptPayload, makeAad, makeResultAad, rehashStoredPayload } from '../crypto/payload';
import { timingSafeEqual } from 'node:crypto';
import { bindingHash, failureMessageMac } from '../audit/canonical';
import { appendAuditEvent } from '../audit/writer';
import { applyEventTx } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';
import { withClient } from '../db/pool';
import type { Clock } from '../clock';
import { signReceipt } from '../receipt/signer';
import type { DecisionReceiptMarker, StoredReceipt } from '../receipt/types';
import { buildReceipt, findReceipt, insertReceiptRow, receiptKeysOf } from '../receipt/repair';
import { receiptSlotTag } from '../audit/tags';
import { TxAudit } from '../audit/TxAudit';
import type { ChainedEvent } from '../audit/chain';
import {
  loadRunView, metaOf, reportRowMismatch, reportUnproven, VIEW_ROW_COLUMNS, type RunView, type ViewRow,
} from '../audit/proof';
import { isUnavailableError } from '../db/pool';
import type {
  ApproveInput, ApproveResult,
  GetDetailInput, GetDetailResult,
  GetRunResultResult,
  GetStatusInput, GetStatusResult,
  RejectInput, RejectResult,
} from './types';
import { boundedCiphertext, boundedPayloadKeyId, boundedText, SIZE_LIMITS } from '../db/sizeLimits';

export type GetReceiptResult =
  | { kind: 'found'; stored: StoredReceipt }
  | { kind: 'not_found' }
  /** The run can't be proven from its audit events (AUDIT_PROOF_FAILED). */
  | { kind: 'unverified' }
  /** Stored rows name the decision, but none verifies with the gateway's receipt keys (RECEIPT_INVALID). */
  | { kind: 'invalid' };

export interface ApprovalService {
  getStatus(input: GetStatusInput): Promise<GetStatusResult>;
  getDetail(input: GetDetailInput): Promise<GetDetailResult>;
  approve(input: ApproveInput): Promise<ApproveResult>;
  reject(input: RejectInput): Promise<RejectResult>;
  getReceipt(correlationId: string): Promise<GetReceiptResult>;
  getRunResult(correlationId: string, actorId: string): Promise<GetRunResultResult>;
}

export function createApprovalService(
  pool: Pool,
  config: GatewayConfig,
  clock?: Clock,
): ApprovalService {
  return {
    getStatus: (input) => getStatus(pool, config, input),
    getDetail: (input) => getDetail(pool, config, input),
    approve:   (input) => approve(pool, config, clock, input),
    reject:    (input) => reject(pool, config, clock, input),
    getReceipt: (correlationId) => getReceipt(pool, config, correlationId),
    getRunResult: (correlationId, actorId) => getRunResult(pool, config, correlationId, actorId),
  };
}

/*
 * Every path here proves the run from its HMAC-verified audit events
 * (src/audit/proof.ts, viewRun) before it shows or decides anything. The run
 * row, quorum_votes and approval_receipts are written by a role an attacker
 * may hold (the gateway's own database login), so they are only an index:
 *  - a run with no verified proposal (or events that don't form a legal
 *    lifecycle) is AUDIT_PROOF_FAILED: never shown as real, never decided;
 *  - read paths use the chain's values where the row differs, and report it
 *    (run_row_mismatch); decisions refuse (AUDIT_PROOF_FAILED);
 *  - votes and binding-hash strikes are counted from verified events only;
 *  - a stored receipt counts only if its signature verifies (findReceipt).
 */

/** The text for a failure recorded before the failure event carried the message's MAC. */
export const LEGACY_FAILURE_MESSAGE = 'Connector call failed (details were not recorded in the audit log)';
/** The text when the stored message no longer matches the MAC in its failure event. */
export const ALTERED_FAILURE_MESSAGE = 'Connector call failed (the stored details do not match the audit log)';

type Proven = { kind: 'proven'; view: RunView } | { kind: 'unverified' } | { kind: 'integrity_failed' };

/**
 * Row fields bound into the payload (binding hash and ciphertext AAD). A row
 * that differs from its proposal here is answered PAYLOAD_INTEGRITY_FAILED, as
 * before Stage 2; any other difference is AUDIT_PROOF_FAILED.
 */
const PAYLOAD_BOUND = new Set(['tool_name', 'payload_hash', 'catalog_version', 'actor_id', 'idempotency_key']);

/** Proves a run; reports what doesn't hold. `strict`: a row that differs from its chain is refused too. */
async function prove(db: Pool | PoolClient, config: GatewayConfig, row: ViewRow, site: string, strict: boolean): Promise<Proven> {
  const v = await loadRunView(db, config.auditHmacKeys, row, site);
  if (!v.ok) {
    reportUnproven(site, row, v.check, v.detail);
    return { kind: 'unverified' };
  }
  reportRowMismatch(site, row, v.value.mismatches);
  if (strict && v.value.mismatches.length > 0) {
    return v.value.mismatches.some(f => PAYLOAD_BOUND.has(f)) ? { kind: 'integrity_failed' } : { kind: 'unverified' };
  }
  return { kind: 'proven', view: v.value };
}

/** Read paths (not strict): only 'unverified' can come back. */
const unverified = { kind: 'unverified' } as const;

/** Two hex MACs, compared in constant time. */
function macEqual(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}

const voterIds = (view: RunView): string[] => view.votes.map(v => v.actorId);

async function getStatus(pool: Pool, config: GatewayConfig, input: GetStatusInput): Promise<GetStatusResult> {
  const { rows } = await pool.query<ViewRow>(
    `SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE correlation_id = $1 AND actor_id = $2`,
    [input.correlationId, input.actorId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  const p = await prove(pool, config, rows[0], 'agent_status', false);
  if (p.kind !== 'proven') return unverified;
  const { view } = p;
  if (view.proposal.actorId !== input.actorId) return { kind: 'not_found' };
  const q = view.proposal.quorumThreshold;
  return {
    kind: 'found',
    status: view.state,
    correlationId: view.proposal.correlationId,
    ttlExpiresAt: view.proposal.ttlExpiresAt,
    approved: view.approved !== null,
    ...(q > 1 ? { quorumThreshold: q, votesSoFar: view.votes.length } : {}),
  };
}

interface DetailRow extends ViewRow {
  payload_encrypted: Buffer | null;
  payload_key_id: string | null;
}

async function getDetail(pool: Pool, config: GatewayConfig, input: GetDetailInput): Promise<GetDetailResult> {
  return withClient(pool, async (client: PoolClient) => {
    try {
      await client.query('BEGIN');

      // Lock the run row for the duration of the flood check + audit write.
      const { rows } = await client.query<DetailRow>(
        `SELECT ${VIEW_ROW_COLUMNS}, ${boundedCiphertext()}, ${boundedPayloadKeyId()}
         FROM action_runs WHERE correlation_id = $1 FOR UPDATE`,
        [input.correlationId],
      );
      const r = rows[0];
      if (!r || r.current_state !== 'pending_approval' || !r.payload_encrypted) {
        await client.query('ROLLBACK');
        return { kind: 'not_found' };
      }

      // Only a run the chain proves pending is shown for a decision.
      const p = await prove(client, config, r, 'approval_detail', true);
      if (p.kind !== 'proven') {
        await client.query('ROLLBACK');
        return p;
      }
      const { view } = p;
      const prop = view.proposal;

      // Known scaling boundary: the FOR UPDATE lock on the action_runs row is held across
      // the appendAuditEvent call, which acquires the audit_chain_head lock.  Under heavy
      // approver-detail load, all concurrent reads for the same run serialise here and also
      // contend with every other chain append.  Mitigation: shard the chain or batch appends.
      // Write detail_viewed on every detail view. Fail closed: if this throws, no payload is returned.
      try {
        await appendAuditEvent(client, {
          actionRunId: r.id,
          correlationId: prop.correlationId,
          eventType: 'detail_viewed',
          actorId: input.approverId,
          toolName: prop.toolName,
          // No payload is exposed by this event; use all-zeros as a neutral sentinel
          // that satisfies the '^[0-9a-f]{64}$' DB constraint.
          payloadHash: '0'.repeat(64),
          metadata: { approver_id: input.approverId },
        }, config.auditHmacKeys);
      } catch (auditErr) {
        logger.error({ correlationId: input.correlationId, err: auditErr }, 'detail_viewed audit write failed');
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        return { kind: 'audit_error' };
      }

      let plaintext: string;
      try {
        const aad = makeAad(prop.actorId, prop.idempotencyKey, prop.toolName, prop.catalogVersion);
        const keyId = r.payload_key_id ?? config.payloadKeys.activeKeyId;
        plaintext = decryptPayload(config.payloadKeys, keyId, r.payload_encrypted, aad);
      } catch (err) {
        logger.error({ correlationId: input.correlationId, err: err }, 'decryptPayload failed');
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        return { kind: 'decrypt_error' };
      }

      let payload: unknown;
      try {
        payload = JSON.parse(plaintext);
      } catch (err) {
        logger.error({ correlationId: input.correlationId, err: err }, 'JSON.parse failed');
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        return { kind: 'decrypt_error' };
      }

      if (bindingHash(prop.toolName, prop.catalogVersion, payload) !== prop.payloadHash) {
        logger.error({ correlationId: input.correlationId }, 'PAYLOAD_INTEGRITY_FAILED');
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        return { kind: 'integrity_failed' };
      }

      await client.query('COMMIT');
      const voted = voterIds(view);
      return {
        kind: 'found',
        payload,
        bindingHash: prop.payloadHash,
        catalogVersion: prop.catalogVersion,
        toolName: prop.toolName,
        actionClass: prop.actionClass,
        actorId: prop.actorId,
        ttlExpiresAt: prop.ttlExpiresAt,
        ...(prop.quorumThreshold > 1 ? {
          quorumThreshold: prop.quorumThreshold,
          votesSoFar: voted.length,
          votedApproverIds: voted,
          hasVoted: voted.includes(input.approverId),
        } : {}),
      };
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
}

interface DecideRow extends ViewRow {
  payload_encrypted: Buffer | null;
  payload_key_id: string | null;
  db_now: Date;
}

/** Locks the run row (FOR UPDATE) inside the caller's transaction. */
async function lockRun(c: PoolClient, correlationId: string): Promise<DecideRow | null> {
  const { rows } = await c.query<DecideRow>(
    `SELECT ${VIEW_ROW_COLUMNS}, ${boundedCiphertext()}, ${boundedPayloadKeyId()}, clock_timestamp() AS db_now
       FROM action_runs WHERE correlation_id = $1 FOR UPDATE`,
    [correlationId],
  );
  return rows[0] ?? null;
}

/** Runs `fn` in one transaction; it returns the result and whether to commit. */
async function inTx<T>(pool: Pool, fn: (c: PoolClient) => Promise<{ commit: boolean; result: T }>): Promise<T> {
  return withClient(pool, async (c: PoolClient) => {
    await c.query('BEGIN');
    try {
      const { commit, result } = await fn(c);
      await c.query(commit ? 'COMMIT' : 'ROLLBACK');
      return result;
    } catch (err) {
      try { await c.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
}

const keep = <T>(result: T) => ({ commit: true, result });
const drop = <T>(result: T) => ({ commit: false, result });

/**
 * Approve (or vote, on a quorum run), in one transaction with the run row
 * locked: the run must be proven pending from its verified events, and the
 * row must agree with them (AUDIT_PROOF_FAILED otherwise; nothing is written).
 * Strikes and votes are counted from verified events only. The receipt is
 * signed and stored in the same transaction.
 */
async function approve(pool: Pool, config: GatewayConfig, clock: Clock | undefined, input: ApproveInput): Promise<ApproveResult> {
  return inTx<ApproveResult>(pool, async c => {
    const row = await lockRun(c, input.correlationId);
    if (!row) return drop({ kind: 'not_found' });

    // Cannot approve a run whose outcome is unknown — requires operator resolution.
    if (row.current_state === 'outcome_unknown') return drop({ kind: 'outcome_unknown' });

    const p = await prove(c, config, row, 'approve', true);
    if (p.kind !== 'proven') return drop(p);
    const { view } = p;
    const prop = view.proposal;

    if (view.state === 'pending_approval') {
      // Integrity check: re-derive binding hash from stored ciphertext.
      if (!row.payload_encrypted) {
        logger.error({ correlationId: input.correlationId }, 'PAYLOAD_INTEGRITY_FAILED: missing ciphertext on approve');
        return drop({ kind: 'integrity_failed' });
      }
      const keyId = row.payload_key_id ?? config.payloadKeys.activeKeyId;
      let recomputed: string;
      try {
        const aad = makeAad(prop.actorId, prop.idempotencyKey, prop.toolName, prop.catalogVersion);
        recomputed = rehashStoredPayload(config.payloadKeys, keyId, row.payload_encrypted, aad, prop.toolName, prop.catalogVersion);
      } catch (err) {
        logger.error({ correlationId: input.correlationId, err: err }, 'integrity check failed on approve');
        return drop({ kind: 'integrity_failed' });
      }
      if (recomputed !== prop.payloadHash) {
        logger.error({ correlationId: input.correlationId }, 'PAYLOAD_INTEGRITY_FAILED on approve');
        return drop({ kind: 'integrity_failed' });
      }

      // TTL check FIRST (DB time) — an expired run with a wrong hash must expire, not count a mismatch strike.
      if (prop.ttlExpiresAt !== null && row.db_now > prop.ttlExpiresAt) {
        const res = await applyEventTx(c, row.id, { type: 'expire' }, config, undefined, undefined, clock);
        return res.ok ? keep({ kind: 'approval_expired' }) : drop({ kind: 'conflict', reason: res.reason });
      }

      // CATALOG_CHANGED: fail closed if catalog version has changed since proposal.
      if (prop.catalogVersion !== (config.catalogVersion ?? null)) {
        const res = await applyEventTx(c, row.id, { type: 'catalog_mismatch' }, config, undefined, undefined, clock);
        return res.ok ? keep({ kind: 'catalog_changed' }) : drop({ kind: 'conflict', reason: res.reason });
      }

      // Hash check: wrong hash → record a strike; 3 verified strikes → reject.
      if (input.bindingHash !== recomputed) {
        await appendAuditEvent(c, {
          actionRunId: row.id,
          correlationId: prop.correlationId,
          eventType: 'approval_hash_mismatch',
          actorId: input.approverId,
          toolName: prop.toolName,
          payloadHash: prop.payloadHash,
          metadata: { approver_id: input.approverId },
        }, config.auditHmacKeys, clock);
        const strikes = view.strikes.length + 1;
        if (strikes >= 3) {
          // A failed reject self-heals on the next attempt — the strike count persists
          // and the fourth attempt will re-reject. A correct hash can still approve.
          await applyEventTx(c, row.id, { type: 'reject', approverId: input.approverId }, config,
            { strikes }, undefined, clock, ReasonCode.PAYLOAD_HASH_MISMATCH);
        }
        return keep({ kind: 'payload_hash_mismatch' });
      }
    }

    if (prop.quorumThreshold > 1) return castQuorumVote(c, config, clock, row, view, input);

    // Hash matched (or the run is not pending_approval: the transition is refused below).
    const tx = new TxAudit(clock);
    const result = await applyEventTx(c, row.id, {
      type: 'approve',
      approverId: input.approverId,
      payloadHash: input.bindingHash,
    }, config, { ...(input.via ? { via: input.via } : {}), ...receiptMarker(config, view) }, tx, clock);

    if (!result.ok) {
      if (result.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) return drop({ kind: 'self_approval_forbidden' });
      return drop({ kind: 'conflict', reason: result.reason });
    }
    const written = await tx.flush(c, config.auditHmacKeys);
    switch (result.state) {
      case 'approved':
        await storeReceiptTx(c, config, view, written, 'approved');
        return keep({ kind: 'approved' });
      case 'expired':  return keep({ kind: 'approval_expired' });
      // Defence in depth: machine-level hash check still runs.
      case 'rejected': return keep({ kind: 'payload_hash_mismatch' });
      default:         return drop({ kind: 'conflict', reason: ReasonCode.INVALID_TRANSITION });
    }
  });
}

/**
 * One approver's vote on a quorum run (inside approve's transaction, row
 * locked). "Already voted" and the count come from verified quorum_vote
 * events: a quorum_votes row proves nothing, and a junk one doesn't block a vote.
 */
async function castQuorumVote(
  c: PoolClient, config: GatewayConfig, clock: Clock | undefined, row: DecideRow, view: RunView, input: ApproveInput,
): Promise<{ commit: boolean; result: ApproveResult }> {
  const prop = view.proposal;
  if (view.state !== 'pending_approval') {
    if (view.state === 'expired') return drop({ kind: 'approval_expired' });
    return drop({ kind: 'conflict', reason: ReasonCode.INVALID_TRANSITION });
  }
  // Self-approval check (service-layer fast-fail before any write).
  if (prop.actorId === input.approverId) return drop({ kind: 'self_approval_forbidden' });
  if (view.votes.some(v => v.actorId === input.approverId)) return drop({ kind: 'duplicate_vote' });

  // The quorum_votes row is kept as an index; it decides nothing (a junk row there is ignored).
  await c.query(
    `INSERT INTO quorum_votes (action_run_id, approver_id, via, payload_hash)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (action_run_id, approver_id) DO NOTHING`,
    [row.id, input.approverId, input.via ?? null, input.bindingHash],
  );
  await appendAuditEvent(c, {
    actionRunId: row.id,
    correlationId: prop.correlationId,
    eventType: 'quorum_vote',
    actorId: input.approverId,
    toolName: prop.toolName,
    payloadHash: prop.payloadHash,
    metadata: { approver_id: input.approverId, ...(input.via ? { via: input.via } : {}) },
  }, config.auditHmacKeys, clock);

  const voters = [...voterIds(view), input.approverId];
  if (voters.length < prop.quorumThreshold) {
    return keep({ kind: 'vote_recorded', votesSoFar: voters.length, quorumThreshold: prop.quorumThreshold });
  }

  // Threshold met: apply the approve event in the same transaction.
  const tx = new TxAudit(clock);
  const applied = await applyEventTx(
    c, row.id,
    { type: 'approve', approverId: input.approverId, payloadHash: input.bindingHash },
    config, { ...receiptMarker(config, view) }, tx, clock,
  );
  if (!applied.ok) {
    if (applied.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) return drop({ kind: 'self_approval_forbidden' });
    return drop({ kind: 'conflict', reason: applied.reason });
  }
  const written = await tx.flush(c, config.auditHmacKeys);
  await storeReceiptTx(c, config, view, written, 'approved', voters);
  return keep({ kind: 'approved' });
}

async function reject(pool: Pool, config: GatewayConfig, clock: Clock | undefined, input: RejectInput): Promise<RejectResult> {
  return inTx<RejectResult>(pool, async c => {
    const row = await lockRun(c, input.correlationId);
    if (!row) return drop({ kind: 'not_found' });
    const p = await prove(c, config, row, 'reject', true);
    if (p.kind !== 'proven') return drop(unverified);
    const { view } = p;

    const extraMeta: Record<string, unknown> = { ...receiptMarker(config, view) };
    if (input.via) extraMeta['via'] = input.via;
    if (input.rejectionNote) extraMeta['rejection_note'] = input.rejectionNote;

    const tx = new TxAudit(clock);
    const result = await applyEventTx(c, row.id, { type: 'reject', approverId: input.approverId }, config,
      Object.keys(extraMeta).length > 0 ? extraMeta : undefined, tx, clock);
    if (!result.ok) return drop({ kind: 'conflict', reason: result.reason });
    const written = await tx.flush(c, config.auditHmacKeys);
    if (result.state === 'rejected') await storeReceiptTx(c, config, view, written, 'rejected');
    return keep({ kind: 'rejected' });
  });
}

/**
 * The receipt marker for an approve/reject decision event (empty with receipt
 * signing off). It goes into the event's metadata, so the audit HMAC covers it:
 * receipt repair signs automatically only decisions that carry it, and takes
 * the two receipt fields no other chained event records from it.
 */
function receiptMarker(config: GatewayConfig, view: RunView): { receipt?: DecisionReceiptMarker } {
  if (!config.receiptSigningKeys) return {};
  return {
    receipt: {
      key_id: config.receiptSigningKeys.activeKeyId,
      ttl_expires_at: view.proposal.ttlExpiresAt ? view.proposal.ttlExpiresAt.toISOString() : null,
      quorum_threshold: view.proposal.quorumThreshold,
    },
  };
}

/**
 * Signs and stores the decision's receipt inside the decision's transaction,
 * from the proven proposal and the decision event just written. No other
 * receipt can exist for that event yet, so a junk row can't take its place.
 * If signing or storing fails, the decision still commits, with a
 * receipt_write_failed event; receipt repair signs it later.
 */
async function storeReceiptTx(
  c: PoolClient, config: GatewayConfig, view: RunView, written: ChainedEvent[],
  decision: 'approved' | 'rejected', approverIds?: string[],
): Promise<void> {
  const keys = config.receiptSigningKeys;
  if (!keys) return;
  const prop = view.proposal;
  const ev = written.find(e => e.eventType === decision && e.actionRunId === prop.runId);
  if (!ev) {
    logger.error({ correlationId: prop.correlationId, decision }, 'receipt: the decision event was not written');
    return;
  }
  let stored: StoredReceipt;
  let slot: string;
  try {
    const tag = receiptSlotTag(config.auditHmacKeys, ev);
    if (tag === null) throw new Error('the decision event\'s audit key is not in the key ring');
    slot = tag;
    stored = signReceipt(buildReceipt({
      correlationId: prop.correlationId,
      toolName: prop.toolName,
      catalogVersion: prop.catalogVersion,
      payloadHash: prop.payloadHash,
      ttlExpiresAt: prop.ttlExpiresAt,
      quorumThreshold: prop.quorumThreshold,
      decision,
      approverId: ev.actorId,
      event: { seqNo: ev.seqNo, eventHash: ev.eventHash, createdAt: new Date(ev.createdAt) },
      ...(prop.quorumThreshold > 1 ? { approverIds: approverIds ?? [] } : {}),
    }, keys.activeKeyId), keys);
  } catch (err) {
    logger.error({ correlationId: prop.correlationId, err }, 'receipt: sign failed');
    await appendReceiptFailedEvent(c, config, view, ev.actorId, (err as Error).message);
    return;
  }
  await c.query('SAVEPOINT receipt');
  try {
    await insertReceiptRow(c, stored, slot);
    await c.query('RELEASE SAVEPOINT receipt');
  } catch (err) {
    if (isUnavailableError(err)) throw err;
    await c.query('ROLLBACK TO SAVEPOINT receipt');
    logger.error({ correlationId: prop.correlationId, err }, 'receipt: DB insert failed');
    await appendReceiptFailedEvent(c, config, view, ev.actorId, (err as Error).message);
  }
}

async function appendReceiptFailedEvent(
  c: PoolClient, config: GatewayConfig, view: RunView, approverId: string, errorMessage: string,
): Promise<void> {
  await appendAuditEvent(c, {
    actionRunId: view.proposal.runId,
    correlationId: view.proposal.correlationId,
    eventType: 'receipt_write_failed',
    actorId: approverId,
    toolName: view.proposal.toolName,
    payloadHash: view.proposal.payloadHash,
    metadata: { error: errorMessage },
  }, config.auditHmacKeys);
}

/** The receipt for a proven run's decision: only one whose signature verifies. */
async function receiptFor(pool: Pool, config: GatewayConfig, view: RunView, site: string): Promise<GetReceiptResult> {
  const d = view.decision;
  if (!d) return { kind: 'not_found' };
  const found = await findReceipt(pool, receiptKeysOf(config), {
    correlationId: view.proposal.correlationId,
    decision: d.eventType as 'approved' | 'rejected',
    seqNo: d.seqNo,
    eventHash: d.eventHash,
    hmacKeyId: d.hmacKeyId,
  }, site);
  if (found.kind === 'valid') return { kind: 'found', stored: found.stored };
  return found.kind === 'invalid' ? { kind: 'invalid' } : { kind: 'not_found' };
}

async function getReceipt(pool: Pool, config: GatewayConfig, correlationId: string): Promise<GetReceiptResult> {
  const { rows } = await pool.query<ViewRow>(
    `SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE correlation_id = $1`, [correlationId]);
  if (!rows[0]) return { kind: 'not_found' };
  const p = await prove(pool, config, rows[0], 'receipt_api', false);
  if (p.kind !== 'proven') return unverified;
  return receiptFor(pool, config, p.view, 'receipt_api');
}

async function getRunResult(
  pool: Pool,
  config: GatewayConfig,
  correlationId: string,
  actorId: string,
): Promise<GetRunResultResult> {
  const { rows } = await pool.query<ViewRow & {
    result_encrypted: Buffer | null; result_key_id: string | null; failure_message: string | null;
    result_live: boolean; result_expired: boolean; result_too_large: boolean;
  }>(
    `SELECT ${VIEW_ROW_COLUMNS},
            result_encrypted, ${boundedText('result_key_id', SIZE_LIMITS.keyIdBytes)}, result_too_large, failure_message,
            -- Expiry is checked here with DB time, so output stops being served even if the
            -- sweeper has not purged it yet.
            COALESCE(result_expires_at >  clock_timestamp(), false) AS result_live,
            COALESCE(result_expires_at <= clock_timestamp(), false) AS result_expired
     FROM action_runs
     WHERE correlation_id = $1 AND actor_id = $2`,
    [correlationId, actorId],
  );
  const r = rows[0];
  if (!r) return { kind: 'not_found' };
  const p = await prove(pool, config, r, 'run_result', false);
  if (p.kind !== 'proven') return unverified;
  const { view } = p;
  if (view.proposal.actorId !== actorId) return { kind: 'not_found' };

  // Everything below comes from verified events (the chain wins over the row).
  const result: GetRunResultResult & { kind: 'found' } = { kind: 'found', state: view.state };
  const reason = metaOf(view.last)['reason'];
  if (typeof reason === 'string') result.reasonCode = reason;
  const note = view.rejected ? metaOf(view.rejected)['rejection_note'] : undefined;
  if (typeof note === 'string' && note !== '') result.rejectionNote = note;
  if (view.state === 'failed' || view.state === 'outcome_unknown') {
    const m = metaOf(view.last);
    if (m['source'] === 'executor') {
      const status = m['status_code'];
      // The row's message, only while it matches the MAC in the verified event.
      const mac = m['failure_message_mac'];
      const key = config.auditHmacKeys.keys.get(view.last.hmacKeyId);
      let message = LEGACY_FAILURE_MESSAGE;
      if (typeof mac === 'string' && key !== undefined) {
        if (typeof r.failure_message === 'string' && macEqual(failureMessageMac(key, r.failure_message), mac)) {
          message = r.failure_message;
        } else {
          message = ALTERED_FAILURE_MESSAGE;
          reportRowMismatch('run_result', r, ['failure_message']);
        }
      }
      result.failure = { ...(typeof status === 'number' ? { statusCode: status } : {}), message };
    }
  }

  if (view.state === 'executed') {
    // The output is bound (AEAD) to this run id, the proven proposer and tool.
    let output: unknown;
    let haveOutput = false;
    if (r.result_live && r.result_encrypted && r.result_key_id) {
      try {
        const plaintext = decryptPayload(
          config.payloadKeys, r.result_key_id, r.result_encrypted,
          makeResultAad(r.id, view.proposal.actorId, view.proposal.toolName),
        );
        output = JSON.parse(plaintext);
        haveOutput = true;
      } catch (err) {
        logger.error({ correlationId, err: err }, 'getRunResult: stored output failed to decrypt');
      }
    }
    if (haveOutput) result.output = output;
    else if (r.result_expired) result.outputUnavailable = 'expired';
    else if (r.result_too_large) result.outputUnavailable = 'too_large';
    else result.outputUnavailable = 'not_stored';
  }

  const receipt = await receiptFor(pool, config, view, 'run_result');
  if (receipt.kind === 'found') result.receipt = receipt.stored;
  else if (receipt.kind === 'invalid') result.receiptInvalid = true;

  return result;
}
