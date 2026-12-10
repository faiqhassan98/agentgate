import type { Pool } from 'pg';
import type { GatewayConfig } from '../config';
import { decryptPayload, makeAad } from '../crypto/payload';
import { hashCanonical } from '../audit/canonical';
import { applyEvent } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';
import type { Clock } from '../clock';
import { systemClock } from '../clock';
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
  clock: Clock = systemClock,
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
    tool_name: string; action_class: string;
    ttl_expires_at: Date | null; current_state: string;
  }>(
    `SELECT actor_id, idempotency_key, payload_encrypted, payload_hash, payload_key_id,
            tool_name, action_class, ttl_expires_at, current_state
     FROM action_runs WHERE correlation_id = $1`,
    [input.correlationId],
  );
  if (!rows[0]) return { kind: 'not_found' };
  const r = rows[0];

  if (r.current_state !== 'pending_approval') return { kind: 'not_found' };
  if (!r.payload_encrypted) return { kind: 'not_found' };

  let plaintext: string;
  try {
    const aad = makeAad(r.actor_id, r.idempotency_key);
    const keyId = r.payload_key_id ?? config.payloadKeys.activeKeyId;
    plaintext = decryptPayload(config.payloadKeys, keyId, r.payload_encrypted, aad);
  } catch (err) {
    console.error('decryptPayload failed for correlation_id', input.correlationId, (err as Error).message);
    return { kind: 'decrypt_error' };
  }

  if (hashCanonical(plaintext) !== r.payload_hash) {
    console.error('PAYLOAD_INTEGRITY_FAILED for correlation_id', input.correlationId);
    return { kind: 'integrity_failed' };
  }

  let payload: unknown;
  try {
    payload = JSON.parse(plaintext);
  } catch (err) {
    console.error('JSON.parse failed for correlation_id', input.correlationId, (err as Error).message);
    return { kind: 'decrypt_error' };
  }

  return {
    kind: 'found',
    payload,
    payloadHash: r.payload_hash,
    toolName: r.tool_name,
    actionClass: r.action_class,
    actorId: r.actor_id,
    ttlExpiresAt: r.ttl_expires_at,
  };
}

async function approve(pool: Pool, config: GatewayConfig, clock: Clock, input: ApproveInput): Promise<ApproveResult> {
  const run = await findRun(pool, input.correlationId);
  if (!run) return { kind: 'not_found' };

  const result = await applyEvent(pool, run.id, {
    type: 'approve',
    approverId: input.approverId,
    payloadHash: input.payloadHash,
    now: clock.now(),
  }, config.auditHmacKeys, clock);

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
  }, config.auditHmacKeys);

  if (!result.ok) return { kind: 'conflict', reason: result.reason };
  return { kind: 'rejected' };
}

async function findRun(pool: Pool, correlationId: string): Promise<{ id: string } | null> {
  const { rows } = await pool.query<{ id: string }>(
    'SELECT id FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  return rows[0] ?? null;
}
