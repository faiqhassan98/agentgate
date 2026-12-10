import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '../config';
import { connectFromPool } from '../db/pool';
import { canonicalize, hashCanonical } from '../audit/canonical';
import { encryptPayload, makeAad } from '../crypto/payload';
import { appendAuditEvent } from '../audit/writer';
import { TxAudit } from '../audit/TxAudit';
import { applyEventTx } from '../state-machine/repository';
import { lookupTool } from '../tools/registry';
import { ReasonCode } from '../errors/codes';
import { TERMINAL_STATES } from '../state-machine/machine';
import type { State } from '../state-machine/machine';
import type { PolicyFn } from '../policy/types';
import type { ProposeInput, ProposeResult } from './types';

export interface ActionService {
  propose(input: ProposeInput): Promise<ProposeResult>;
}

export function createActionService(
  pool: Pool,
  config: GatewayConfig,
  policy: PolicyFn,
): ActionService {
  return { propose: (input) => propose(pool, config, policy, input) };
}

async function propose(
  pool: Pool,
  config: GatewayConfig,
  policy: PolicyFn,
  input: ProposeInput,
): Promise<ProposeResult> {
  const { actorId, idempotencyKey, toolName, payload, advisorySignal } = input;
  const now = input.now ?? new Date();

  const toolDef = lookupTool(toolName);
  if (!toolDef) return { kind: 'tool_not_found' };

  let canonical: string;
  try {
    canonical = canonicalize(payload);
  } catch {
    return { kind: 'payload_invalid' };
  }
  if (Buffer.byteLength(canonical, 'utf8') > 262144) return { kind: 'payload_too_large' };

  const hash = hashCanonical(canonical);
  const aad = makeAad(actorId, idempotencyKey);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, canonical, aad);
  const correlationId = randomUUID();
  const ttlExpiresAt = new Date(now.getTime() + config.defaultTtlSeconds * 1000);

  const client = await connectFromPool(pool);
  try {
    await client.query('BEGIN');

    const catalogVersion = config.catalogVersion ?? null;

    const { rows: inserted } = await client.query<{
      id: string; correlation_id: string; current_state: string;
      ttl_expires_at: Date; payload_hash: string;
    }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id,
          payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'proposed', $9, $10, $11)
       ON CONFLICT (actor_id, idempotency_key) DO NOTHING
       RETURNING id, correlation_id, current_state, ttl_expires_at, payload_hash`,
      [idempotencyKey, correlationId, toolName, toolDef.actionClass, actorId,
       hash, encrypted, payloadKeyId, toolDef.riskTier, ttlExpiresAt, catalogVersion],
    );

    if (inserted.length === 0) {
      return await handleIdempotentConflict(client, pool, config, actorId, idempotencyKey, hash);
    }

    const run = inserted[0];
    const txAudit = new TxAudit(now);

    // Collect 'proposed' event — will be flushed just before COMMIT.
    txAudit.collect({
      actionRunId: run.id,
      eventType: 'proposed',
      actorId,
      toolName,
      payloadHash: hash,
      payloadRedacted: null,
      metadata: {
        idempotency_key: idempotencyKey,
        action_class: toolDef.actionClass,
        risk_tier: toolDef.riskTier,
        ...(catalogVersion !== null ? { catalog_version: catalogVersion } : {}),
      },
    });

    // Policy evaluation (advisory lock taken here) + state transition.
    // Audit events from applyEventTx are also collected via txAudit.
    const policyOutput = await policy({
      toolName,
      actionClass: toolDef.actionClass,
      riskTier: toolDef.riskTier,
      actorId,
      idempotencyKey,
      payload,
      advisorySignal,
      now,
    }, client);

    const result = await applyEventTx(
      client, run.id, policyOutput.event, config.auditHmacKeys,
      { policy: policyOutput.verdicts },
      txAudit,
    );

    if (!result.ok) {
      await client.query('ROLLBACK');
      // txAudit collected events are discarded on ROLLBACK — no chain gap.
      return { kind: 'conflict', reason: result.reason };
    }

    if (result.state === 'pending_approval') {
      await client.query(
        `INSERT INTO pending_approval (correlation_id, action_run_id, payload_hash, ttl_expires_at)
         VALUES ($1, $2, $3, $4)`,
        [run.correlation_id, run.id, hash, ttlExpiresAt],
      );
    }

    // Flush all collected audit events just before COMMIT.
    // The chain-head FOR UPDATE lock is held only during this flush.
    await txAudit.flush(client, config.auditHmacKeys);
    await client.query('COMMIT');

    if (result.state === 'pending_approval') {
      return { kind: 'pending_approval', correlationId: run.correlation_id, ttlExpiresAt };
    }
    if (result.state === 'blocked') {
      return { kind: 'blocked', correlationId: run.correlation_id, reason: result.reason! };
    }
    return { kind: 'auto', state: result.state as State, correlationId: run.correlation_id };
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch { /* ignore if already committed/rolled back */ }
    throw e;
  } finally {
    client.release();
  }
}

async function handleIdempotentConflict(
  client: PoolClient,
  pool: Pool,
  config: GatewayConfig,
  actorId: string,
  idempotencyKey: string,
  incomingHash: string,
): Promise<ProposeResult> {
  const { rows } = await client.query<{
    id: string; correlation_id: string; current_state: string;
    ttl_expires_at: Date; payload_hash: string; tool_name: string;
  }>(
    `SELECT id, correlation_id, current_state, ttl_expires_at, payload_hash, tool_name
     FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2`,
    [actorId, idempotencyKey],
  );

  if (!rows[0]) {
    await client.query('ROLLBACK');
    throw new Error('idempotency conflict but no existing row found');
  }

  const ex = rows[0];

  if (ex.payload_hash !== incomingHash) {
    await client.query('ROLLBACK');

    const { rows: capRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE actor_id = $1 AND event_type = 'idempotency_mismatch'
         AND created_at >= NOW() - INTERVAL '5 minutes'`,
      [actorId],
    );
    if (Number(capRows[0].cnt) >= 10) {
      return { kind: 'idempotent_mismatch_capped' };
    }

    // Write mismatch audit in its own committed transaction (separate from the rolled-back one).
    const auditClient = await connectFromPool(pool);
    try {
      await auditClient.query('BEGIN');
      await appendAuditEvent(auditClient, {
        actionRunId: ex.id,
        eventType: 'idempotency_mismatch',
        actorId,
        toolName: ex.tool_name,
        payloadHash: ex.payload_hash,
        metadata: {
          reason: ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH,
          attempted_hash: incomingHash,
        },
      }, config.auditHmacKeys);
      await auditClient.query('COMMIT');
    } catch (auditErr) {
      console.error('idempotency_mismatch audit write failed', (auditErr as Error).message);
      try { await auditClient.query('ROLLBACK'); } catch { /* ignore */ }
    } finally {
      auditClient.release();
    }

    return { kind: 'idempotent_mismatch' };
  }

  await client.query('COMMIT');

  if (TERMINAL_STATES.has(ex.current_state as State)) {
    return { kind: 'idempotent', status: ex.current_state as State, correlationId: ex.correlation_id };
  }
  return { kind: 'idempotent', status: ex.current_state as State, correlationId: ex.correlation_id, ttlExpiresAt: ex.ttl_expires_at };
}
