import express from 'express';
import type { Pool } from 'pg';
import type { GatewayConfig } from '../config';
import { requireRole } from '../auth/middleware';
import { decryptPayload, makeAad } from '../crypto/payload';
import { applyEvent } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';

export function approvalRouter(pool: Pool, config: GatewayConfig): express.Router {
  const router = express.Router();

  // GET /approval/:id — agent polls for run status, scoped by actor_id (item 9)
  router.get('/:id', requireRole('agent'), async (req, res, next): Promise<void> => {
    try {
      const { rows } = await pool.query<{
        correlation_id: string; current_state: string;
        ttl_expires_at: Date | null; approved_by: string | null; reason?: string;
      }>(
        `SELECT correlation_id, current_state, ttl_expires_at, approved_by
         FROM action_runs WHERE correlation_id = $1 AND actor_id = $2`,
        [req.params['id'], req.identity.actorId],
      );

      if (!rows[0]) { res.status(404).json({ error: 'NOT_FOUND' }); return; }
      const r = rows[0];
      res.status(200).json({
        status: r.current_state,
        correlation_id: r.correlation_id,
        ttl_expires_at: r.ttl_expires_at,
        ...(r.approved_by ? { approved_by: r.approved_by } : {}),
      });
    } catch (err) {
      next(err);
    }
  });

  // GET /approval/:id/detail — approver sees decrypted payload before deciding
  router.get('/:id/detail', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const { rows } = await pool.query<{
        actor_id: string; idempotency_key: string; payload_encrypted: Buffer | null;
        payload_hash: string; tool_name: string; action_class: string;
        ttl_expires_at: Date | null;
      }>(
        `SELECT actor_id, idempotency_key, payload_encrypted, payload_hash,
                tool_name, action_class, ttl_expires_at
         FROM action_runs WHERE correlation_id = $1`,
        [req.params['id']],
      );

      if (!rows[0]) { res.status(404).json({ error: 'NOT_FOUND' }); return; }
      const r = rows[0];

      if (!r.payload_encrypted) {
        res.status(404).json({ error: 'PAYLOAD_NOT_STORED' });
        return;
      }

      let payload: unknown;
      try {
        const aad = makeAad(r.actor_id, r.idempotency_key);
        payload = JSON.parse(decryptPayload(config.payloadEncryptionKey, r.payload_encrypted, aad));
      } catch (err) {
        console.error('decryptPayload failed for correlation_id', req.params['id'], (err as Error).message);
        res.status(500).json({ error: 'internal' });
        return;
      }

      res.status(200).json({
        payload,
        payload_hash: r.payload_hash,
        tool_name: r.tool_name,
        action_class: r.action_class,
        actor_id: r.actor_id,
        ttl_expires_at: r.ttl_expires_at,
      });
    } catch (err) {
      next(err);
    }
  });

  // POST /approval/:id/approve
  router.post('/:id/approve', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const payloadHash = (req.body as Record<string, unknown>)?.payload_hash;
      if (!payloadHash || typeof payloadHash !== 'string') {
        res.status(400).json({ error: 'MISSING_FIELD', field: 'payload_hash' });
        return;
      }
      if (!/^[0-9a-fA-F]{64}$/.test(payloadHash)) {
        res.status(400).json({ error: 'INVALID_FIELD', field: 'payload_hash', detail: 'must be 64 hex chars' });
        return;
      }

      const run = await findRunByCorrelationId(pool, req.params['id'] as string);
      if (!run) { res.status(404).json({ error: 'NOT_FOUND' }); return; }

      const result = await applyEvent(pool, run.id, {
        type: 'approve',
        approverId: req.identity.actorId,
        payloadHash,
        now: new Date(),
      }, config.auditHmacKey);

      // Map result on ok:false
      if (!result.ok) {
        if (result.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) {
          res.status(403).json({ error: result.reason });
        } else {
          res.status(409).json({ error: result.reason });
        }
        return;
      }

      // Map result on ok:true by resulting state (item 6)
      switch (result.state) {
        case 'approved':
          res.status(200).json({ status: 'approved' });
          break;
        case 'expired':
          res.status(409).json({ error: ReasonCode.APPROVAL_EXPIRED });
          break;
        case 'rejected':
          res.status(409).json({ error: result.reason ?? ReasonCode.PAYLOAD_HASH_MISMATCH });
          break;
        default:
          res.status(409).json({ error: 'UNEXPECTED_STATE' });
      }
    } catch (err) {
      next(err);
    }
  });

  // POST /approval/:id/reject
  router.post('/:id/reject', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const run = await findRunByCorrelationId(pool, req.params['id'] as string);
      if (!run) { res.status(404).json({ error: 'NOT_FOUND' }); return; }

      const result = await applyEvent(pool, run.id, {
        type: 'reject',
        approverId: req.identity.actorId,
      }, config.auditHmacKey);

      if (!result.ok) {
        res.status(409).json({ error: result.reason });
        return;
      }
      res.status(200).json({ status: 'rejected' });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

async function findRunByCorrelationId(pool: Pool, correlationId: string): Promise<{ id: string } | null> {
  const { rows } = await pool.query<{ id: string }>(
    'SELECT id FROM action_runs WHERE correlation_id = $1',
    [correlationId],
  );
  return rows[0] ?? null;
}
