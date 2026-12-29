import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '../config';
import { logger } from '../logger';
import { decryptPayload, makeAad, makeResultAad, rehashStoredPayload } from '../crypto/payload';
import { bindingHash } from '../audit/canonical';
import { appendAuditEvent } from '../audit/writer';
import { applyEvent, applyEventTx } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';
import { withClient } from '../db/pool';
import type { Clock } from '../clock';
import { signReceipt } from '../receipt/signer';
import type { ApprovalReceipt, DecisionReceiptMarker, StoredReceipt } from '../receipt/types';
import { buildReceipt, fetchApproverIds, insertReceipt } from '../receipt/repair';
import type {
  ApproveInput, ApproveResult,
  GetDetailInput, GetDetailResult,
  GetRunResultResult,
  GetStatusInput, GetStatusResult,
  RejectInput, RejectResult,
} from './types';

export type GetReceiptResult =
  | { kind: 'found'; stored: StoredReceipt }
  | { kind: 'not_found' };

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
    getStatus: (input) => getStatus(pool, input),
    getDetail: (input) => getDetail(pool, config, input),
    approve:   (input) => approve(pool, config, clock, input),
    reject:    (input) => reject(pool, config, clock, input),
    getReceipt: (correlationId) => getReceipt(pool, correlationId),
    getRunResult: (correlationId, actorId) => getRunResult(pool, config, correlationId, actorId),
  };
}

async function getStatus(pool: Pool, input: GetStatusInput): Promise<GetStatusResult> {
  const { rows } = await pool.query<{
    id: string; correlation_id: string; current_state: string;
    ttl_expires_at: Date | null; approved_by: string | null;
    quorum_threshold: number;
  }>(
    `SELECT id, correlation_id, current_state, ttl_expires_at, approved_by, quorum_threshold
     FROM action_runs WHERE correlation_id = $1 AND actor_id = $2`,
    [input.correlationId, input.actorId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  const r = rows[0];

  let votesSoFar: number | undefined;
  if (r.quorum_threshold > 1) {
    const { rows: voteRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM quorum_votes WHERE action_run_id = $1`,
      [r.id],
    );
    votesSoFar = Number(voteRows[0]!.cnt);
  }

  return {
    kind: 'found',
    status: r.current_state,
    correlationId: r.correlation_id,
    ttlExpiresAt: r.ttl_expires_at,
    approved: r.approved_by !== null,
    ...(r.quorum_threshold > 1 ? { quorumThreshold: r.quorum_threshold, votesSoFar } : {}),
  };
}

async function getDetail(pool: Pool, config: GatewayConfig, input: GetDetailInput): Promise<GetDetailResult> {
  const txResult = await getDetailTx(pool, config, input);
  if (txResult.kind !== 'found') return txResult;

  // Phase 2: quorum vote read — plain pool query, fully outside the transaction.
  // getDetailTx has already released its client before returning here.
  // Destructure _runId out before returning — it's an internal carrier, not part of GetDetailResult.
  const { _runId: runId, ...baseFound } = txResult;

  if (txResult.quorumThreshold !== undefined && txResult.quorumThreshold > 1) {
    const { rows: voteRows } = await pool.query<{ approver_id: string }>(
      `SELECT approver_id FROM quorum_votes WHERE action_run_id = $1 ORDER BY voted_at ASC`,
      [runId],
    );
    const votedApproverIds = voteRows.map(v => v.approver_id);
    return {
      ...baseFound,
      votesSoFar: votedApproverIds.length,
      votedApproverIds,
      hasVoted: votedApproverIds.includes(input.approverId),
    };
  }

  return baseFound;
}

// getDetailTx returns `_runId` (the internal DB row id) so the outer function can
// query quorum_votes without re-fetching the run.  It is stripped before the
// result leaves getDetail().
type DetailTxResult =
  | (Extract<GetDetailResult, { kind: 'found' }> & { _runId: string })
  | Exclude<GetDetailResult, { kind: 'found' }>;

async function getDetailTx(pool: Pool, config: GatewayConfig, input: GetDetailInput): Promise<DetailTxResult> {
  return withClient(pool, async (client: PoolClient) => {
    try {
      await client.query('BEGIN');

      // Lock the run row for the duration of the flood check + audit write.
      const { rows } = await client.query<{
        id: string; actor_id: string; idempotency_key: string;
        payload_encrypted: Buffer | null;
        payload_hash: string; payload_key_id: string | null;
        tool_name: string; action_class: string; catalog_version: string | null;
        ttl_expires_at: Date | null; current_state: string;
        quorum_threshold: number;
      }>(
        `SELECT id, actor_id, idempotency_key, payload_encrypted, payload_hash, payload_key_id,
                tool_name, action_class, catalog_version, ttl_expires_at, current_state,
                quorum_threshold
         FROM action_runs WHERE correlation_id = $1 FOR UPDATE`,
        [input.correlationId],
      );
      if (!rows[0]) {
        await client.query('ROLLBACK');
        return { kind: 'not_found' };
      }
      const r = rows[0];

      if (r.current_state !== 'pending_approval') {
        await client.query('ROLLBACK');
        return { kind: 'not_found' };
      }
      if (!r.payload_encrypted) {
        await client.query('ROLLBACK');
        return { kind: 'not_found' };
      }

      // Known scaling boundary: the FOR UPDATE lock on the action_runs row is held across
      // the appendAuditEvent call, which acquires the audit_chain_head lock.  Under heavy
      // approver-detail load, all concurrent reads for the same run serialise here and also
      // contend with every other chain append.  Mitigation: shard the chain or batch appends.
      // Write detail_viewed on every detail view. Fail closed: if this throws, no payload is returned.
      try {
        await appendAuditEvent(client, {
          actionRunId: r.id,
          correlationId: input.correlationId,
          eventType: 'detail_viewed',
          actorId: input.approverId,
          toolName: r.tool_name,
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

      const catalogVersion = r.catalog_version ?? null;
      let plaintext: string;
      try {
        const aad = makeAad(r.actor_id, r.idempotency_key, r.tool_name, catalogVersion);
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

      if (bindingHash(r.tool_name, catalogVersion, payload) !== r.payload_hash) {
        logger.error({ correlationId: input.correlationId }, 'PAYLOAD_INTEGRITY_FAILED');
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        return { kind: 'integrity_failed' };
      }

      await client.query('COMMIT');
      return {
        kind: 'found',
        _runId: r.id,
        payload,
        bindingHash: r.payload_hash,
        catalogVersion,
        toolName: r.tool_name,
        actionClass: r.action_class,
        actorId: r.actor_id,
        ttlExpiresAt: r.ttl_expires_at,
        ...(r.quorum_threshold > 1 ? { quorumThreshold: r.quorum_threshold } : {}),
      };
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
}

async function approve(pool: Pool, config: GatewayConfig, clock: Clock | undefined, input: ApproveInput): Promise<ApproveResult> {
  const run = await findRun(pool, input.correlationId);
  if (!run) return { kind: 'not_found' };

  // Cannot approve a run whose outcome is unknown — requires operator resolution.
  if (run.current_state === 'outcome_unknown') return { kind: 'outcome_unknown' };

  if (run.current_state === 'pending_approval') {
    // Integrity check: re-derive binding hash from stored ciphertext.
    if (!run.payload_encrypted) {
      logger.error({ correlationId: input.correlationId }, 'PAYLOAD_INTEGRITY_FAILED: missing ciphertext on approve');
      return { kind: 'integrity_failed' };
    }
    const keyId = run.payload_key_id ?? config.payloadKeys.activeKeyId;
    let recomputed: string;
    try {
      const aad = makeAad(run.actor_id, run.idempotency_key, run.tool_name, run.catalog_version);
      recomputed = rehashStoredPayload(
        config.payloadKeys, keyId, run.payload_encrypted, aad,
        run.tool_name, run.catalog_version,
      );
      if (recomputed !== run.payload_hash) {
        logger.error({ correlationId: input.correlationId }, 'PAYLOAD_INTEGRITY_FAILED on approve');
        return { kind: 'integrity_failed' };
      }
    } catch (err) {
      logger.error({ correlationId: input.correlationId, err: err }, 'integrity check failed on approve');
      return { kind: 'integrity_failed' };
    }

    // TTL check FIRST (using DB time captured in findRun) — an expired run with a
    // wrong hash must expire, not count a mismatch strike.
    if (run.ttl_expires_at !== null && run.db_now > run.ttl_expires_at) {
      const expireResult = await applyEvent(pool, run.id, { type: 'expire' }, config, clock);
      if (!expireResult.ok) return { kind: 'conflict', reason: expireResult.reason };
      return { kind: 'approval_expired' };
    }

    // CATALOG_CHANGED: fail closed if catalog version has changed since proposal.
    const runCatalogVersion = run.catalog_version ?? null;
    const activeCatalogVersion = config.catalogVersion ?? null;
    if (runCatalogVersion !== activeCatalogVersion) {
      const catResult = await applyEvent(pool, run.id, { type: 'catalog_mismatch' }, config, clock);
      if (!catResult.ok) return { kind: 'conflict', reason: catResult.reason };
      return { kind: 'catalog_changed' };
    }

    // Hash check: wrong hash → record a strike; 3 strikes → reject.
    if (input.bindingHash !== recomputed) {
      return handleHashMismatch(pool, config, clock, run, input);
    }
  }

  // For quorum runs (threshold > 1), record a vote instead of immediately approving.
  if (run.quorum_threshold > 1) {
    return castQuorumVote(pool, config, clock, run, input);
  }

  // Hash matched (or run is not pending_approval) — apply the approve event.
  const result = await applyEvent(pool, run.id, {
    type: 'approve',
    approverId: input.approverId,
    payloadHash: input.bindingHash,
  }, config, clock, { ...(input.via ? { via: input.via } : {}), ...receiptMarker(config, run) });

  if (!result.ok) {
    if (result.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) return { kind: 'self_approval_forbidden' };
    return { kind: 'conflict', reason: result.reason };
  }

  if (result.state === 'approved') {
    // Non-blocking: write receipt after the approval is committed.
    writeReceipt(pool, config, run, 'approved', 'approved', input.approverId).catch((err: unknown) => {
      logger.error({ correlationId: input.correlationId, err: err }, 'writeReceipt: unexpected error');
    });
    return { kind: 'approved' };
  }
  switch (result.state) {
    case 'expired':  return { kind: 'approval_expired' };
    // Defence in depth: machine-level hash check still runs.
    case 'rejected': return { kind: 'payload_hash_mismatch' };
    default:         return { kind: 'conflict', reason: ReasonCode.INVALID_TRANSITION };
  }
}

/**
 * Records an approval_hash_mismatch audit event and, on the third strike,
 * rejects the run — all inside one transaction holding FOR UPDATE on the run row
 * so concurrent strikes are serial.
 */
async function handleHashMismatch(
  pool: Pool,
  config: GatewayConfig,
  clock: Clock | undefined,
  run: RunRow,
  input: ApproveInput,
): Promise<ApproveResult> {
  return withClient(pool, async (client: PoolClient) => {
    try {
      await client.query('BEGIN');

      // Re-lock the row; re-verify state and TTL under the lock.
      const { rows: lockRows } = await client.query<{
        current_state: string; ttl_expires_at: Date | null; db_now: Date;
      }>(
        `SELECT current_state, ttl_expires_at, clock_timestamp() AS db_now
         FROM action_runs WHERE id = $1 FOR UPDATE`,
        [run.id],
      );
      if (!lockRows[0]) {
        await client.query('ROLLBACK');
        return { kind: 'not_found' };
      }
      const locked = lockRows[0];

      if (locked.current_state !== 'pending_approval') {
        await client.query('ROLLBACK');
        if (locked.current_state === 'expired') return { kind: 'approval_expired' };
        return { kind: 'payload_hash_mismatch' };
      }
      if (locked.ttl_expires_at !== null && locked.db_now > locked.ttl_expires_at) {
        await client.query('ROLLBACK');
        await applyEvent(pool, run.id, { type: 'expire' }, config, clock);
        return { kind: 'approval_expired' };
      }

      // Append the mismatch event inside this transaction.
      await appendAuditEvent(client, {
        actionRunId: run.id,
        correlationId: run.correlation_id,
        eventType: 'approval_hash_mismatch',
        actorId: input.approverId,
        toolName: run.tool_name,
        payloadHash: run.payload_hash,
        metadata: { approver_id: input.approverId },
      }, config.auditHmacKeys, clock);

      // Count strikes, including the one just written.
      const { rows: countRows } = await client.query<{ cnt: string }>(
        `SELECT COUNT(*) AS cnt FROM audit_events
         WHERE action_run_id = $1 AND event_type = 'approval_hash_mismatch'`,
        [run.id],
      );
      const strikes = Number(countRows[0]!.cnt);

      if (strikes >= 3) {
        // Third strike: apply reject with PAYLOAD_HASH_MISMATCH reason in the same tx.
        // applyEventTx does its own SELECT FOR UPDATE; re-locking the same row in the
        // same transaction is safe in PostgreSQL (idempotent row lock).
        // A failed reject self-heals on the next attempt — the strike count persists
        // and the fourth attempt will re-reject. A correct hash can still approve.
        await applyEventTx(
          client, run.id,
          { type: 'reject', approverId: input.approverId },
          config,
          { strikes },
          undefined,
          clock,
          ReasonCode.PAYLOAD_HASH_MISMATCH,
        );
      }

      await client.query('COMMIT');
      return { kind: 'payload_hash_mismatch' };
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
}

async function reject(pool: Pool, config: GatewayConfig, clock: Clock | undefined, input: RejectInput): Promise<RejectResult> {
  const run = await findRun(pool, input.correlationId);
  if (!run) return { kind: 'not_found' };

  const extraMeta: Record<string, unknown> = { ...receiptMarker(config, run) };
  if (input.via) extraMeta['via'] = input.via;
  if (input.rejectionNote) extraMeta['rejection_note'] = input.rejectionNote;

  const result = await applyEvent(pool, run.id, {
    type: 'reject',
    approverId: input.approverId,
  }, config, clock, Object.keys(extraMeta).length > 0 ? extraMeta : undefined);

  if (!result.ok) return { kind: 'conflict', reason: result.reason };

  if (result.state === 'rejected') {
    writeReceipt(pool, config, run, 'rejected', 'rejected', input.approverId).catch((err: unknown) => {
      logger.error({ correlationId: input.correlationId, err: err }, 'writeReceipt: unexpected error');
    });
  }
  return { kind: 'rejected' };
}

/**
 * The receipt marker for an approve/reject decision event (empty with receipt
 * signing off). It goes into the event's metadata, so the audit HMAC covers it:
 * receipt repair signs automatically only decisions that carry it, and takes
 * the two receipt fields no other chained event records from it.
 */
function receiptMarker(config: GatewayConfig, run: RunRow): { receipt?: DecisionReceiptMarker } {
  if (!config.receiptSigningKeys) return {};
  return {
    receipt: {
      key_id: config.receiptSigningKeys.activeKeyId,
      ttl_expires_at: run.ttl_expires_at ? run.ttl_expires_at.toISOString() : null,
      quorum_threshold: run.quorum_threshold,
    },
  };
}

interface RunRow {
  id: string;
  correlation_id: string;
  actor_id: string;
  idempotency_key: string;
  tool_name: string;
  catalog_version: string | null;
  payload_hash: string;
  payload_encrypted: Buffer | null;
  payload_key_id: string | null;
  current_state: string;
  ttl_expires_at: Date | null;
  db_now: Date;
  quorum_threshold: number;
}

async function findRun(pool: Pool, correlationId: string): Promise<RunRow | null> {
  const { rows } = await pool.query<RunRow>(
    `SELECT id, correlation_id, actor_id, idempotency_key, tool_name, catalog_version,
            payload_hash, payload_encrypted, payload_key_id, current_state,
            ttl_expires_at, quorum_threshold, clock_timestamp() AS db_now
     FROM action_runs WHERE correlation_id = $1`,
    [correlationId],
  );
  return rows[0] ?? null;
}

async function getReceipt(pool: Pool, correlationId: string): Promise<GetReceiptResult> {
  const { rows } = await pool.query<{
    receipt_json: unknown; signature: string;
  }>(
    'SELECT receipt_json, signature FROM approval_receipts WHERE correlation_id = $1',
    [correlationId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  return {
    kind: 'found',
    stored: {
      receipt: rows[0].receipt_json as ApprovalReceipt,
      signature: rows[0].signature,
    },
  };
}

async function writeReceipt(
  pool: Pool,
  config: GatewayConfig,
  run: RunRow,
  decision: 'approved' | 'rejected',
  eventType: 'approved' | 'rejected',
  approverId: string,
): Promise<void> {
  if (!config.receiptSigningKeys) return;

  // Fetch the resulting audit event to get seqNo + eventHash.
  const { rows: evRows } = await pool.query<{
    seq_no: string; event_hash: string; created_at: Date;
  }>(
    `SELECT seq_no, event_hash, created_at FROM audit_events
     WHERE action_run_id = $1 AND event_type = $2
     ORDER BY seq_no DESC LIMIT 1`,
    [run.id, eventType],
  );
  if (!evRows[0]) {
    logger.error({ runId: run.id, eventType }, 'writeReceipt: could not find audit event after apply');
    return;
  }
  const ev = evRows[0];

  const approverIds = run.quorum_threshold > 1 ? await fetchApproverIds(pool, run.id) : undefined;

  let stored: StoredReceipt;
  try {
    const receipt = buildReceipt({
      correlationId: run.correlation_id,
      toolName: run.tool_name,
      catalogVersion: run.catalog_version,
      payloadHash: run.payload_hash,
      ttlExpiresAt: run.ttl_expires_at,
      quorumThreshold: run.quorum_threshold,
      decision,
      approverId,
      event: { seqNo: Number(ev.seq_no), eventHash: ev.event_hash, createdAt: ev.created_at },
      ...(approverIds ? { approverIds } : {}),
    }, config.receiptSigningKeys.activeKeyId);
    stored = signReceipt(receipt, config.receiptSigningKeys);
  } catch (err) {
    logger.error({ runId: run.id, err: err }, 'writeReceipt: sign failed');
    await appendReceiptFailedEvent(pool, config, run, approverId, (err as Error).message);
    return;
  }

  try {
    await insertReceipt(pool, stored);
  } catch (err) {
    logger.error({ runId: run.id, err: err }, 'writeReceipt: DB insert failed');
    await appendReceiptFailedEvent(pool, config, run, approverId, (err as Error).message);
  }
}

async function castQuorumVote(
  pool: Pool,
  config: GatewayConfig,
  clock: Clock | undefined,
  run: RunRow,
  input: ApproveInput,
): Promise<ApproveResult> {
  return withClient(pool, async (client: PoolClient) => {
    try {
      await client.query('BEGIN');

      // Lock the run row to serialise concurrent votes and prevent TOCTOU on state/TTL.
      const { rows: lockRows } = await client.query<{
        current_state: string; ttl_expires_at: Date | null; db_now: Date;
      }>(
        `SELECT current_state, ttl_expires_at, clock_timestamp() AS db_now
         FROM action_runs WHERE id = $1 FOR UPDATE`,
        [run.id],
      );
      if (!lockRows[0]) {
        await client.query('ROLLBACK');
        return { kind: 'not_found' };
      }
      const locked = lockRows[0];

      if (locked.current_state !== 'pending_approval') {
        await client.query('ROLLBACK');
        if (locked.current_state === 'expired') return { kind: 'approval_expired' };
        return { kind: 'conflict', reason: ReasonCode.INVALID_TRANSITION };
      }
      if (locked.ttl_expires_at !== null && locked.db_now > locked.ttl_expires_at) {
        await client.query('ROLLBACK');
        await applyEvent(pool, run.id, { type: 'expire' }, config, clock);
        return { kind: 'approval_expired' };
      }

      // Self-approval check (service-layer fast-fail before touching quorum_votes).
      if (run.actor_id === input.approverId) {
        await client.query('ROLLBACK');
        return { kind: 'self_approval_forbidden' };
      }

      // Insert vote; ON CONFLICT DO NOTHING detects duplicate votes.
      const insertResult = await client.query(
        `INSERT INTO quorum_votes (action_run_id, approver_id, via, payload_hash)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (action_run_id, approver_id) DO NOTHING`,
        [run.id, input.approverId, input.via ?? null, input.bindingHash],
      );
      if (insertResult.rowCount === 0) {
        await client.query('ROLLBACK');
        return { kind: 'duplicate_vote' };
      }

      // Append quorum_vote audit event inside the same transaction.
      await appendAuditEvent(client, {
        actionRunId: run.id,
        correlationId: run.correlation_id,
        eventType: 'quorum_vote',
        actorId: input.approverId,
        toolName: run.tool_name,
        payloadHash: run.payload_hash,
        metadata: { approver_id: input.approverId, ...(input.via ? { via: input.via } : {}) },
      }, config.auditHmacKeys, clock);

      // Count votes so far (includes the one just inserted).
      const { rows: countRows } = await client.query<{ cnt: string }>(
        `SELECT COUNT(*) AS cnt FROM quorum_votes WHERE action_run_id = $1`,
        [run.id],
      );
      const votesSoFar = Number(countRows[0]!.cnt);

      if (votesSoFar >= run.quorum_threshold) {
        // Threshold met: apply the approve event in the same transaction.
        // applyEventTx does its own SELECT; re-locking the same row in the same
        // transaction is safe in PostgreSQL (idempotent row lock).
        const applyResult = await applyEventTx(
          client, run.id,
          { type: 'approve', approverId: input.approverId, payloadHash: input.bindingHash },
          config,
          { ...receiptMarker(config, run) },
          undefined,
          clock,
        );
        if (!applyResult.ok) {
          if (applyResult.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) {
            await client.query('ROLLBACK');
            return { kind: 'self_approval_forbidden' };
          }
          await client.query('ROLLBACK');
          return { kind: 'conflict', reason: applyResult.reason };
        }
        await client.query('COMMIT');
        writeReceipt(pool, config, run, 'approved', 'approved', input.approverId).catch((err: unknown) => {
          logger.error({ correlationId: run.correlation_id, err: err }, 'writeReceipt: unexpected error');
        });
        return { kind: 'approved' };
      }

      await client.query('COMMIT');
      return { kind: 'vote_recorded', votesSoFar, quorumThreshold: run.quorum_threshold };
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
}

async function getRunResult(
  pool: Pool,
  config: GatewayConfig,
  correlationId: string,
  actorId: string,
): Promise<GetRunResultResult> {
  const { rows } = await pool.query<{
    id: string; current_state: string; tool_name: string;
    reason_code: string | null; rejection_note: string | null;
    result_encrypted: Buffer | null; result_key_id: string | null;
    result_live: boolean; result_expired: boolean; result_too_large: boolean;
    failure_status: number | null; failure_message: string | null;
  }>(
    `SELECT ar.id, ar.current_state, ar.tool_name,
            ar.result_encrypted, ar.result_key_id, ar.result_too_large,
            ar.failure_status, ar.failure_message,
            -- Expiry is checked here with DB time, so output stops being served even if the
            -- sweeper has not purged it yet.
            COALESCE(ar.result_expires_at >  clock_timestamp(), false) AS result_live,
            COALESCE(ar.result_expires_at <= clock_timestamp(), false) AS result_expired,
            ae.metadata->>'reason' AS reason_code,
            rej.metadata->>'rejection_note' AS rejection_note
     FROM action_runs ar
     -- Only state transitions carry metadata.to; later non-state events must not hide the reason.
     LEFT JOIN LATERAL (
       SELECT metadata FROM audit_events
       WHERE action_run_id = ar.id AND metadata ? 'to'
       ORDER BY seq_no DESC LIMIT 1
     ) ae ON true
     LEFT JOIN LATERAL (
       SELECT metadata FROM audit_events
       WHERE action_run_id = ar.id AND event_type = 'rejected'
       ORDER BY seq_no DESC LIMIT 1
     ) rej ON true
     WHERE ar.correlation_id = $1 AND ar.actor_id = $2`,
    [correlationId, actorId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  const r = rows[0];

  const result: GetRunResultResult & { kind: 'found' } = { kind: 'found', state: r.current_state };
  if (r.reason_code) result.reasonCode = r.reason_code;
  if (r.rejection_note) result.rejectionNote = r.rejection_note;
  if (r.failure_message !== null) {
    result.failure = {
      ...(r.failure_status !== null ? { statusCode: r.failure_status } : {}),
      message: r.failure_message,
    };
  }

  if (r.current_state === 'executed') {
    let output: unknown;
    let haveOutput = false;
    if (r.result_live && r.result_encrypted && r.result_key_id) {
      try {
        const plaintext = decryptPayload(
          config.payloadKeys, r.result_key_id, r.result_encrypted,
          makeResultAad(r.id, actorId, r.tool_name),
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

  // Fetch the signed receipt for any terminal state — it may exist for approved or rejected.
  const receiptResult = await getReceipt(pool, correlationId);
  if (receiptResult.kind === 'found') result.receipt = receiptResult.stored;

  return result;
}

async function appendReceiptFailedEvent(
  pool: Pool,
  config: GatewayConfig,
  run: RunRow,
  approverId: string,
  errorMessage: string,
): Promise<void> {
  return withClient(pool, async (client: PoolClient) => {
    try {
      await client.query('BEGIN');
      await appendAuditEvent(client, {
        actionRunId: run.id,
        correlationId: run.correlation_id,
        eventType: 'receipt_write_failed',
        actorId: approverId,
        toolName: run.tool_name,
        payloadHash: run.payload_hash,
        metadata: { error: errorMessage },
      }, config.auditHmacKeys);
      await client.query('COMMIT');
    } catch (auditErr) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      logger.error({ runId: run.id, err: auditErr }, 'appendReceiptFailedEvent: audit write also failed');
    }
  });
}
