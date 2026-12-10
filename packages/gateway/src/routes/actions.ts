import express from 'express';
import type { Pool, PoolClient } from 'pg';
import { randomUUID } from 'node:crypto';
import type { GatewayConfig } from '../config';
import { requireRole } from '../auth/middleware';
import { canonicalize, hashCanonical } from '../audit/canonical';
import { encryptPayload, makeAad } from '../crypto/payload';
import { appendAuditEvent } from '../audit/writer';
import { applyEventTx } from '../state-machine/repository';
import { lookupTool } from '../tools/registry';
import { ReasonCode } from '../errors/codes';
import { TERMINAL_STATES } from '../state-machine/machine';
import type { State } from '../state-machine/machine';
import { createPolicyEngine } from '../policy/engine';
import type { PolicyFn } from '../policy/types';

export type { PolicyFn };

export function actionsRouter(
  pool: Pool, config: GatewayConfig, policy: PolicyFn = createPolicyEngine(config),
): express.Router {
  const router = express.Router();

  router.post('/', requireRole('agent'), async (req, res, next): Promise<void> => {
    try {
      const body = req.body as Record<string, unknown> | null | undefined;
      const idempotency_key = body?.idempotency_key;
      const tool_name = body?.tool_name;
      const payload = body?.payload;
      const advisory_signal_raw = body?.advisory_signal;

      if (!idempotency_key || typeof idempotency_key !== 'string') {
        res.status(400).json({ error: ReasonCode.IDEMPOTENCY_KEY_REQUIRED, field: 'idempotency_key' });
        return;
      }
      if (!/^[A-Za-z0-9._:-]{1,128}$/.test(idempotency_key)) {
        res.status(400).json({ error: ReasonCode.IDEMPOTENCY_KEY_INVALID, field: 'idempotency_key' });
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
      if (containsNullByte(payload as Record<string, unknown>)) {
        res.status(400).json({ error: 'PAYLOAD_INVALID' });
        return;
      }

      // Validate advisory_signal if present: must be {confidence: finite number in [0,1]}
      let advisorySignal: { confidence: number } | undefined;
      if (advisory_signal_raw !== undefined) {
        if (
          !advisory_signal_raw ||
          typeof advisory_signal_raw !== 'object' ||
          Array.isArray(advisory_signal_raw)
        ) {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'advisory_signal' });
          return;
        }
        const conf = (advisory_signal_raw as Record<string, unknown>).confidence;
        if (
          typeof conf !== 'number' ||
          !Number.isFinite(conf) ||
          conf < 0 ||
          conf > 1
        ) {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'advisory_signal.confidence' });
          return;
        }
        advisorySignal = { confidence: conf };
      }

      const toolDef = lookupTool(tool_name);
      if (!toolDef) {
        res.status(400).json({ error: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED });
        return;
      }

      let canonical: string;
      try {
        canonical = canonicalize(payload);
      } catch {
        res.status(400).json({ error: 'PAYLOAD_INVALID' });
        return;
      }
      if (Buffer.byteLength(canonical, 'utf8') > 262144) {
        res.status(400).json({ error: 'PAYLOAD_TOO_LARGE' });
        return;
      }
      const hash = hashCanonical(canonical);

      const actorId = req.identity.actorId;
      const aad = makeAad(actorId, idempotency_key);
      const encrypted = encryptPayload(config.payloadEncryptionKey, canonical, aad);

      const correlationId = randomUUID();
      const now = new Date();
      const ttlExpiresAt = new Date(now.getTime() + config.defaultTtlSeconds * 1000);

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
          await handleIdempotentConflict(client, pool, config, actorId, idempotency_key, hash, res);
          return;
        }

        const run = inserted[0];

        // Proposed audit event in the same transaction (§6)
        await appendAuditEvent(client, {
          actionRunId: run.id,
          eventType: 'proposed',
          actorId,
          toolName: tool_name,
          payloadHash: hash,
          payloadRedacted: null,
          metadata: { idempotency_key, action_class: toolDef.actionClass, risk_tier: toolDef.riskTier },
        }, config.auditHmacKey);

        // Policy evaluation + state transition in same transaction
        const policyOutput = await policy({
          toolName: tool_name,
          actionClass: toolDef.actionClass,
          riskTier: toolDef.riskTier,
          actorId,
          idempotencyKey: idempotency_key,
          payload,
          advisorySignal,
          now,
        }, client);

        const result = await applyEventTx(client, run.id, policyOutput.event, config.auditHmacKey, {
          policy: policyOutput.verdicts,
        });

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

function containsNullByte(obj: Record<string, unknown>): boolean {
  const stack: unknown[] = [obj];
  while (stack.length) {
    const node = stack.pop();
    if (typeof node === 'string') {
      if (node.includes('\u0000')) return true;
    } else if (node !== null && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (k.includes('\u0000')) return true;
        stack.push(v);
      }
    }
  }
  return false;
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
    await client.query('ROLLBACK');
    res.status(500).json({ error: 'internal' });
    return;
  }

  const ex = rows[0];

  if (ex.payload_hash !== incomingHash) {
    await client.query('ROLLBACK');

    // Cap: if actor has ≥10 idempotency_mismatch events in 5 minutes, return 429 silently.
    const { rows: capRows } = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE actor_id = $1 AND event_type = 'idempotency_mismatch'
         AND created_at >= NOW() - INTERVAL '5 minutes'`,
      [actorId],
    );
    if (Number(capRows[0].cnt) >= 10) {
      res.status(429).json({ error: ReasonCode.IDEMPOTENCY_MISMATCH_CAP });
      return;
    }

    // Write mismatch audit in a fresh, committed transaction (§5 — idempotency mismatch)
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
    } catch (auditErr) {
      console.error('idempotency_mismatch audit write failed', ex.correlation_id, (auditErr as Error).message);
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
