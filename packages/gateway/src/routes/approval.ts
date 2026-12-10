import express from 'express';
import type { Pool } from 'pg';
import type { GatewayConfig } from '../config';
import { requireRole } from '../auth/middleware';
import { decryptPayload, makeAad } from '../crypto/payload';
import { hashCanonical } from '../audit/canonical';
import { applyEvent } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function approvalRouter(pool: Pool, config: GatewayConfig): express.Router {
  const router = express.Router();

  // Validate :id before any handler runs — prevents log injection and unnecessary DB queries
  router.param('id', (req, res, next, id: string) => {
    if (!UUID_RE.test(id)) {
      res.status(404).json({ error: 'NOT_FOUND' });
      return;
    }
    next();
  });

  // GET /approval/:id — agent polls for run status, scoped by actor_id
  router.get('/:id', requireRole('agent'), async (req, res, next): Promise<void> => {
    try {
      const { rows } = await pool.query<{
        correlation_id: string; current_state: string;
        ttl_expires_at: Date | null; approved_by: string | null;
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
        approved: r.approved_by !== null,
      });
    } catch (err) {
      next(err);
    }
  });

  // GET /approval/:id/detail — approver sees decrypted payload before deciding.
  // Only served when the run is still pending_approval; any other state returns 404
  // (run may have expired, been approved, etc. — approver should re-poll first).
  router.get('/:id/detail', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const correlationId = req.params['id'] as string;
      const { rows } = await pool.query<{
        actor_id: string; idempotency_key: string; payload_encrypted: Buffer | null;
        payload_hash: string; tool_name: string; action_class: string;
        ttl_expires_at: Date | null; current_state: string;
      }>(
        `SELECT actor_id, idempotency_key, payload_encrypted, payload_hash,
                tool_name, action_class, ttl_expires_at, current_state
         FROM action_runs WHERE correlation_id = $1`,
        [correlationId],
      );

      if (!rows[0]) { res.status(404).json({ error: 'NOT_FOUND' }); return; }
      const r = rows[0];

      // Only serve the detail view for runs that are awaiting a decision
      if (r.current_state !== 'pending_approval') {
        res.status(404).json({ error: 'NOT_FOUND' });
        return;
      }

      if (!r.payload_encrypted) {
        res.status(404).json({ error: 'PAYLOAD_NOT_STORED' });
        return;
      }

      let plaintext: string;
      try {
        const aad = makeAad(r.actor_id, r.idempotency_key);
        plaintext = decryptPayload(config.payloadEncryptionKey, r.payload_encrypted, aad);
      } catch (err) {
        // Log only correlation_id + generic error message — no payload or key content
        console.error('decryptPayload failed for correlation_id', correlationId, (err as Error).message);
        res.status(500).json({ error: 'internal' });
        return;
      }

      // Re-hash the decrypted canonical string and compare with the stored hash (defence in depth)
      const computedHash = hashCanonical(plaintext);
      if (computedHash !== r.payload_hash) {
        console.error('PAYLOAD_INTEGRITY_FAILED for correlation_id', correlationId, 'hash mismatch');
        res.status(409).json({ error: ReasonCode.PAYLOAD_INTEGRITY_FAILED });
        return;
      }

      let payload: unknown;
      try {
        payload = JSON.parse(plaintext);
      } catch (err) {
        console.error('JSON.parse failed for correlation_id', correlationId, (err as Error).message);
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
      const normalizedHash = payloadHash.toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(normalizedHash)) {
        res.status(400).json({ error: 'INVALID_FIELD', field: 'payload_hash', detail: 'must be 64 hex chars' });
        return;
      }

      const run = await findRunByCorrelationId(pool, req.params['id'] as string);
      if (!run) { res.status(404).json({ error: 'NOT_FOUND' }); return; }

      const result = await applyEvent(pool, run.id, {
        type: 'approve',
        approverId: req.identity.actorId,
        payloadHash: normalizedHash,
        now: new Date(),
      }, config.auditHmacKey);

      if (!result.ok) {
        if (result.reason === ReasonCode.SELF_APPROVAL_FORBIDDEN) {
          res.status(403).json({ error: result.reason });
        } else {
          res.status(409).json({ error: result.reason });
        }
        return;
      }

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
