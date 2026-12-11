import type { Pool } from 'pg';
import type { GatewayConfig } from '../config';
import { decryptPayload, makeAad, rehashStoredPayload } from '../crypto/payload';
import { bindingHash } from '../audit/canonical';
import { applyEvent } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';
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
  const { rows } = await pool.query<{
    actor_id: string; idempotency_key: string; payload_encrypted: Buffer | null;
    payload_hash: string; payload_key_id: string | null;
    tool_name: string; action_class: string; catalog_version: string | null;
    ttl_expires_at: Date | null; current_state: string;
  }>(
    `SELECT actor_id, idempotency_key, payload_encrypted, payload_hash, payload_key_id,
            tool_name, action_class, catalog_version, ttl_expires_at, current_state
     FROM action_runs WHERE correlation_id = $1`,
    [input.correlationId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  const r = rows[0];

  if (r.current_state !== 'pending_approval') return { kind: 'not_found' };
  if (!r.payload_encrypted) return { kind: 'not_found' };

  const catalogVersion = r.catalog_version ?? null;
  let plaintext: string;
  try {
    const aad = makeAad(r.actor_id, r.idempotency_key, r.tool_name, catalogVersion);
    const keyId = r.payload_key_id ?? config.payloadKeys.activeKeyId;
    plaintext = decryptPayload(config.payloadKeys, keyId, r.payload_encrypted, aad);
  } catch (err) {
    console.error('decryptPayload failed for correlation_id', input.correlationId, (err as Error).message);
    return { kind: 'decrypt_error' };
  }

  let payload: unknown;
  try {
    payload = JSON.parse(plaintext);
  } catch (err) {
    console.error('JSON.parse failed for correlation_id', input.correlationId, (err as Error).message);
    return { kind: 'decrypt_error' };
  }

  if (bindingHash(r.tool_name, catalogVersion, payload) !== r.payload_hash) {
    console.error('PAYLOAD_INTEGRITY_FAILED for correlation_id', input.correlationId);
    return { kind: 'integrity_failed' };
  }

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
}

async function approve(pool: Pool, config: GatewayConfig, clock: Clock | undefined, input: ApproveInput): Promise<ApproveResult> {
  const run = await findRun(pool, input.correlationId);
  if (!run) return { kind: 'not_found' };

  // Integrity check: re-derive the binding hash from stored ciphertext before accepting approval.
  // For pending_approval runs, missing ciphertext or unresolvable key is a fail-closed integrity error.
  if (run.current_state === 'pending_approval') {
    if (!run.payload_encrypted) {
      console.error('PAYLOAD_INTEGRITY_FAILED: missing ciphertext on approve for correlation_id', input.correlationId);
      return { kind: 'integrity_failed' };
    }
    const keyId = run.payload_key_id ?? config.payloadKeys.activeKeyId;
    try {
      const aad = makeAad(run.actor_id, run.idempotency_key, run.tool_name, run.catalog_version);
      const recomputed = rehashStoredPayload(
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
  }

  // Cannot approve a run whose outcome is unknown — requires operator resolution.
  if (run.current_state === 'outcome_unknown') return { kind: 'outcome_unknown' };

  // CATALOG_CHANGED: fail closed if the tool catalog has been updated since this run was proposed.
  const runCatalogVersion = run.catalog_version ?? null;
  const activeCatalogVersion = config.catalogVersion ?? null;
  if (runCatalogVersion !== activeCatalogVersion) {
    const catResult = await applyEvent(pool, run.id, { type: 'catalog_mismatch' }, config, clock);
    if (!catResult.ok) return { kind: 'conflict', reason: catResult.reason };
    return { kind: 'catalog_changed' };
  }

  const result = await applyEvent(pool, run.id, {
    type: 'approve',
    approverId: input.approverId,
    payloadHash: input.bindingHash,
    // no `now` — repository injects clock_timestamp() from the DB row lock query
  }, config, clock);

  if (!result.ok) {
    if (result.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) return { kind: 'self_approval_forbidden' };
    return { kind: 'conflict', reason: result.reason };
  }

  switch (result.state) {
    case 'approved':  return { kind: 'approved' };
    case 'expired':   return { kind: 'approval_expired' };
    case 'rejected':  return { kind: 'payload_hash_mismatch' };
    default:          return { kind: 'conflict', reason: ReasonCode.INVALID_TRANSITION };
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
}

async function findRun(pool: Pool, correlationId: string): Promise<RunRow | null> {
  const { rows } = await pool.query<RunRow>(
    `SELECT id, actor_id, idempotency_key, tool_name, catalog_version,
            payload_hash, payload_encrypted, payload_key_id, current_state
     FROM action_runs WHERE correlation_id = $1`,
    [correlationId],
  );
  return rows[0] ?? null;
}
