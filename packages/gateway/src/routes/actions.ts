import express from 'express';
import type { Pool, PoolClient } from 'pg';
import { randomUUID } from 'node:crypto';
import type { GatewayConfig } from '../config';
import { requireRole } from '../auth/middleware';
import { canonicalize, payloadHash } from '../audit/canonical';
import { encryptPayload, makeAad } from '../crypto/payload';
import { appendAuditEvent } from '../audit/writer';
import { applyEventTx } from '../state-machine/repository';
import { lookupTool } from '../tools/registry';
import { ReasonCode } from '../errors/codes';
import { TERMINAL_STATES } from '../state-machine/machine';
import type { Event, State } from '../state-machine/machine';

export type PolicyFn = (params: { toolName: string; actionClass: string; riskTier: number }) => Event;

/** Default stub: escalates everything. Replaced by the full policy engine in item 5. */
function defaultPolicy(): Event {
  return { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION };
}

export function actionsRouter(
  pool: Pool, config: GatewayConfig, policy: PolicyFn = defaultPolicy,
): express.Router {
  const router = express.Router();

  router.post('/', requireRole('agent'), async (req, res, next): Promise<void> => {
    try {
      const body = req.body as Record<string, unknown> | null | undefined;
      const idempotency_key = body?.idempotency_key;
      const tool_name = body?.tool_name;
      const payload = body?.payload;

      if (
        !idempotency_key || typeof idempotency_key !== 'string' ||
        idempotency_key.trim().length === 0 || idempotency_key.length > 128
      ) {
        res.status(400).json({ error: ReasonCode.IDEMPOTENCY_KEY_REQUIRED, field: 'idempotency_key' });
        return;
      }
      if (!tool_name || typeof tool_name !== 'string' || tool_name.length > 128) {
        res.status(400).json({ error: 'MISSING_FIELD', field: 'tool_name' });
        return;
      }
      if (payload === undefined || payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
        res.status(400).json({ error: 'MISSING_FIELD', field: 'payload' });
        return;
      }

      const toolDef = lookupTool(tool_name);
      if (!toolDef) {
        res.status(400).json({ error: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED });
        return;
      }

      let canonical: string;
      let hash: string;
      try {
        canonical = canonicalize(payload);
        hash = payloadHash(payload);
      } catch (err) {
        const msg = (err as Error).message;
        const code = msg.includes('too large') ? 'PAYLOAD_TOO_LARGE'
          : msg.includes('depth') ? 'PAYLOAD_TOO_DEEP'
          : 'PAYLOAD_INVALID';
        res.status(400).json({ error: code });
        return;
      }

      const actorId = req.identity.actorId;
      const aad = makeAad(actorId, idempotency_key);
      const encrypted = encryptPayload(config.payloadEncryptionKey, canonical, aad);

      const correlationId = randomUUID();
      const ttlExpiresAt = new Date(Date.now() + config.defaultTtlSeconds * 1000);

      const client = await pool.connect();
      try {
        await client.query('BEGIN');

        const { rows: inserted } = await client.query<{
          id: string; correlation_id: string; current_state: string; ttl_expires_at: Date; payload_hash: string;
        }>(
          `INSERT INTO action_runs
             (idempotency_key, correlation_id, tool_name, action_class, actor_id,
              payload_hash, payload_encrypted, current_state, risk_tier, ttl_expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'proposed', $8, $9)
           ON CONFLICT (actor_id, idempotency_key) DO NOTHING
           RETURNING id, correlation_id, current_state, ttl_expires_at, payload_hash`,
          [idempotency_key, correlationId, tool_name, toolDef.actionClass, actorId,
           hash, encrypted, toolDef.riskTier, ttlExpiresAt],
        );

        if (inserted.length === 0) {
          // Existing run for this actor + idempotency_key
          await handleIdempotentConflict(client, pool, config, actorId, idempotency_key, hash, res);
          return;
        }

        const run = inserted[0];

        // Proposed audit event in the same transaction (§6, design.md)
        await appendAuditEvent(client, {
          actionRunId: run.id,
          eventType: 'proposed',
          actorId,
          toolName: tool_name,
          payloadHash: hash,
          payloadRedacted: null,
          metadata: { idempotency_key, action_class: toolDef.actionClass, risk_tier: toolDef.riskTier },
        }, config.auditHmacKey);

        // Policy decision + state transition in same transaction (item 5)
        const policyEvent = policy({ toolName: tool_name, actionClass: toolDef.actionClass, riskTier: toolDef.riskTier });
        const result = await applyEventTx(client, run.id, policyEvent, config.auditHmacKey);

        if (!result.ok) {
          await client.query('ROLLBACK');
          res.status(409).json({ error: result.reason });
          return;
        }

        if (result.state === 'pending_approval') {
          await client.query(
            `INSERT INTO pending_approval (correlation_id, action_run_id, payload_hash, ttl_expires_at)
             VALUES ($1, $2, $3, $4)`,
            [run.correlation_id, run.id, hash, ttlExpiresAt],
          );
        }

        await client.query('COMMIT');

        if (result.state === 'pending_approval') {
          res.status(202).json({ status: 'pending_approval', correlation_id: run.correlation_id, ttl_expires_at: ttlExpiresAt });
        } else if (result.state === 'blocked') {
          res.status(200).json({ status: 'blocked', correlation_id: run.correlation_id, reason: result.reason });
        } else {
          res.status(200).json({ status: result.state, correlation_id: run.correlation_id });
        }
      } catch (e) {
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        throw e;
      } finally {
        client.release();
      }
    } catch (err) {
      next(err);
    }
  });

  return router;
}

async function handleIdempotentConflict(
  client: PoolClient,
  pool: Pool,
  config: GatewayConfig,
  actorId: string,
  idempotencyKey: string,
  incomingHash: string,
  res: express.Response,
): Promise<void> {
  const { rows } = await client.query<{
    id: string; correlation_id: string; current_state: string;
    ttl_expires_at: Date; payload_hash: string; tool_name: string;
  }>(
    `SELECT id, correlation_id, current_state, ttl_expires_at, payload_hash, tool_name
     FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2`,
    [actorId, idempotencyKey],
  );

  if (!rows[0]) {
    // Race: should not happen, but handle gracefully
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'internal' });
    return;
  }

  const ex = rows[0];

  if (ex.payload_hash !== incomingHash) {
    await client.query('ROLLBACK');

    // Write mismatch audit in a fresh, committed transaction (item 3 + item 17)
    const auditClient = await pool.connect();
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
      }, config.auditHmacKey);
      await auditClient.query('COMMIT');
    } catch {
      try { await auditClient.query('ROLLBACK'); } catch { /* ignore */ }
    } finally {
      auditClient.release();
    }

    res.status(409).json({ error: ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH });
    return;
  }

  // Same hash — idempotent response
  await client.query('COMMIT');

  if (TERMINAL_STATES.has(ex.current_state as State)) {
    res.status(200).json({ status: ex.current_state, correlation_id: ex.correlation_id });
  } else {
    res.status(200).json({ status: ex.current_state, correlation_id: ex.correlation_id, ttl_expires_at: ex.ttl_expires_at });
  }
}
