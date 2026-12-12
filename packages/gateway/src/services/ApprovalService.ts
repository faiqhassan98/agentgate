import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '../config';
import { decryptPayload, makeAad, rehashStoredPayload } from '../crypto/payload';
import { bindingHash } from '../audit/canonical';
import { appendAuditEvent } from '../audit/writer';
import { applyEvent, applyEventTx } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';
import { connectFromPool } from '../db/pool';
import type { Clock } from '../clock';
import type {
  ApproveInput, ApproveResult,
  GetDetailInput, GetDetailResult,
  GetStatusInput, GetStatusResult,
  RejectInput, RejectResult,
} from './types';

export interface ApprovalService {
  getStatus(input: GetStatusInput): Promise<GetStatusResult>;
  getDetail(input: GetDetailInput): Promise<GetDetailResult>;
  approve(input: ApproveInput): Promise<ApproveResult>;
  reject(input: RejectInput): Promise<RejectResult>;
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
    reject:    (input) => reject(pool, config, input),
  };
}

async function getStatus(pool: Pool, input: GetStatusInput): Promise<GetStatusResult> {
  const { rows } = await pool.query<{
    correlation_id: string; current_state: string;
    ttl_expires_at: Date | null; approved_by: string | null;
  }>(
    `SELECT correlation_id, current_state, ttl_expires_at, approved_by
     FROM action_runs WHERE correlation_id = $1 AND actor_id = $2`,
    [input.correlationId, input.actorId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  const r = rows[0];
  return {
    kind: 'found',
    status: r.current_state,
    correlationId: r.correlation_id,
    ttlExpiresAt: r.ttl_expires_at,
    approved: r.approved_by !== null,
  };
}

async function getDetail(pool: Pool, config: GatewayConfig, input: GetDetailInput): Promise<GetDetailResult> {
  const client: PoolClient = await connectFromPool(pool);
  try {
    await client.query('BEGIN');

    // Lock the run row for the duration of the flood check + audit write.
    const { rows } = await client.query<{
      id: string; actor_id: string; idempotency_key: string;
      payload_encrypted: Buffer | null;
      payload_hash: string; payload_key_id: string | null;
      tool_name: string; action_class: string; catalog_version: string | null;
      ttl_expires_at: Date | null; current_state: string;
    }>(
      `SELECT id, actor_id, idempotency_key, payload_encrypted, payload_hash, payload_key_id,
              tool_name, action_class, catalog_version, ttl_expires_at, current_state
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

    // Flood protection: at most one detail_viewed per (run, approver) per 60 seconds (DB time).
    const { rows: floodRows } = await client.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE action_run_id = $1 AND event_type = 'detail_viewed' AND actor_id = $2
         AND created_at > clock_timestamp() - INTERVAL '60 seconds'`,
      [r.id, input.approverId],
    );
    const recentCount = Number(floodRows[0].cnt);

    if (recentCount === 0) {
      // Write detail_viewed audit event. Fail closed: if this throws, no payload is returned.
      try {
        await appendAuditEvent(client, {
          actionRunId: r.id,
          eventType: 'detail_viewed',
          actorId: input.approverId,
          toolName: r.tool_name,
          // No payload is exposed by this event; use all-zeros as a neutral sentinel
          // that satisfies the '^[0-9a-f]{64}$' DB constraint.
          payloadHash: '0'.repeat(64),
          metadata: { approver_id: input.approverId },
        }, config.auditHmacKeys);
      } catch (auditErr) {
        console.error('detail_viewed audit write failed for correlation_id', input.correlationId, (auditErr as Error).message);
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        return { kind: 'audit_error' };
      }
    }

    const catalogVersion = r.catalog_version ?? null;
    let plaintext: string;
    try {
      const aad = makeAad(r.actor_id, r.idempotency_key, r.tool_name, catalogVersion);
      const keyId = r.payload_key_id ?? config.payloadKeys.activeKeyId;
      plaintext = decryptPayload(config.payloadKeys, keyId, r.payload_encrypted, aad);
    } catch (err) {
      console.error('decryptPayload failed for correlation_id', input.correlationId, (err as Error).message);
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      return { kind: 'decrypt_error' };
    }

    let payload: unknown;
    try {
      payload = JSON.parse(plaintext);
    } catch (err) {
      console.error('JSON.parse failed for correlation_id', input.correlationId, (err as Error).message);
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      return { kind: 'decrypt_error' };
    }

    if (bindingHash(r.tool_name, catalogVersion, payload) !== r.payload_hash) {
      console.error('PAYLOAD_INTEGRITY_FAILED for correlation_id', input.correlationId);
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      return { kind: 'integrity_failed' };
    }

    await client.query('COMMIT');
    return {
      kind: 'found',
      payload,
      bindingHash: r.payload_hash,
      catalogVersion,
      toolName: r.tool_name,
      actionClass: r.action_class,
      actorId: r.actor_id,
      ttlExpiresAt: r.ttl_expires_at,
    };
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  } finally {
    client.release();
  }
}

async function approve(pool: Pool, config: GatewayConfig, clock: Clock | undefined, input: ApproveInput): Promise<ApproveResult> {
  const run = await findRun(pool, input.correlationId);
  if (!run) return { kind: 'not_found' };

  // Cannot approve a run whose outcome is unknown — requires operator resolution.
  if (run.current_state === 'outcome_unknown') return { kind: 'outcome_unknown' };

  if (run.current_state === 'pending_approval') {
    // Integrity check: re-derive binding hash from stored ciphertext.
    if (!run.payload_encrypted) {
      console.error('PAYLOAD_INTEGRITY_FAILED: missing ciphertext on approve for correlation_id', input.correlationId);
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
        console.error('PAYLOAD_INTEGRITY_FAILED on approve for correlation_id', input.correlationId);
        return { kind: 'integrity_failed' };
      }
    } catch (err) {
      console.error('integrity check failed on approve for correlation_id', input.correlationId, (err as Error).message);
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

  // Hash matched (or run is not pending_approval) — apply the approve event.
  const result = await applyEvent(pool, run.id, {
    type: 'approve',
    approverId: input.approverId,
    payloadHash: input.bindingHash,
  }, config, clock);

  if (!result.ok) {
    if (result.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) return { kind: 'self_approval_forbidden' };
    return { kind: 'conflict', reason: result.reason };
  }

  switch (result.state) {
    case 'approved': return { kind: 'approved' };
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
  const client: PoolClient = await connectFromPool(pool);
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
    const strikes = Number(countRows[0].cnt);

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
  } finally {
    client.release();
  }
}

async function reject(pool: Pool, config: GatewayConfig, input: RejectInput): Promise<RejectResult> {
  const run = await findRun(pool, input.correlationId);
  if (!run) return { kind: 'not_found' };

  const result = await applyEvent(pool, run.id, {
    type: 'reject',
    approverId: input.approverId,
  }, config);

  if (!result.ok) return { kind: 'conflict', reason: result.reason };
  return { kind: 'rejected' };
}

interface RunRow {
  id: string;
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
}

async function findRun(pool: Pool, correlationId: string): Promise<RunRow | null> {
  const { rows } = await pool.query<RunRow>(
    `SELECT id, actor_id, idempotency_key, tool_name, catalog_version,
            payload_hash, payload_encrypted, payload_key_id, current_state,
            ttl_expires_at, clock_timestamp() AS db_now
     FROM action_runs WHERE correlation_id = $1`,
    [correlationId],
  );
  return rows[0] ?? null;
}
