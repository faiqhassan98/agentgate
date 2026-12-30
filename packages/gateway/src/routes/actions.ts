import express from 'express';
import { requireRole } from '../auth/middleware';
import { ReasonCode } from '../errors/codes';
import type { ActionService } from '../services/ActionService';
import type { ApprovalService } from '../services/ApprovalService';
import type { EvidenceService } from '../services/EvidenceService';

// Re-export so existing test imports keep working.
export type { PolicyFn } from '../policy/types';

export function actionsRouter(service: ActionService, evidenceService?: EvidenceService, approvalService?: ApprovalService): express.Router {
  const router = express.Router();

  router.post('/', requireRole('agent'), async (req, res, next): Promise<void> => {
    try {
      const body = req.body as Record<string, unknown> | null | undefined;
      const idempotency_key   = body?.idempotency_key;
      const tool_name         = body?.tool_name;
      const payload           = body?.payload;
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
      if (containsInvalidString(payload as Record<string, unknown>)) {
        res.status(400).json({ error: 'PAYLOAD_INVALID' });
        return;
      }

      let advisorySignal: { confidence: number } | undefined;
      if (advisory_signal_raw !== undefined) {
        if (!advisory_signal_raw || typeof advisory_signal_raw !== 'object' || Array.isArray(advisory_signal_raw)) {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'advisory_signal' });
          return;
        }
        const conf = (advisory_signal_raw as Record<string, unknown>).confidence;
        if (typeof conf !== 'number' || !Number.isFinite(conf) || conf < 0 || conf > 1) {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'advisory_signal.confidence' });
          return;
        }
        advisorySignal = { confidence: conf };
      }

      const result = await service.propose({
        actorId: req.identity.actorId,
        idempotencyKey: idempotency_key,
        toolName: tool_name,
        payload: payload as Record<string, unknown>,
        advisorySignal,
      });

      switch (result.kind) {
        case 'tool_not_found':
          res.status(400).json({ error: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED }); return;
        case 'payload_invalid':
          res.status(400).json({ error: 'PAYLOAD_INVALID' }); return;
        case 'payload_too_large':
          res.status(400).json({ error: 'PAYLOAD_TOO_LARGE' }); return;
        case 'pending_approval':
          res.status(202).json({ status: 'pending_approval', correlation_id: result.correlationId, ttl_expires_at: result.ttlExpiresAt }); return;
        case 'blocked':
          res.status(200).json({ status: 'blocked', correlation_id: result.correlationId, reason: result.reason }); return;
        case 'auto':
          res.status(200).json({ status: result.state, correlation_id: result.correlationId }); return;
        case 'idempotent':
          if (result.ttlExpiresAt !== undefined) {
            res.status(200).json({ status: result.status, correlation_id: result.correlationId, ttl_expires_at: result.ttlExpiresAt });
          } else {
            res.status(200).json({ status: result.status, correlation_id: result.correlationId });
          }
          return;
        case 'idempotent_mismatch':
          res.status(409).json({ error: ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH, reason: ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH }); return;
        case 'idempotent_mismatch_capped':
          res.status(429).json({ error: ReasonCode.IDEMPOTENCY_MISMATCH_CAP }); return;
        case 'idempotent_unverified':
          // A run under this key that the audit log doesn't prove (not written by the gateway): use a new key.
          res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED, reason: ReasonCode.AUDIT_PROOF_FAILED }); return;
        case 'rate_limited':
          res.status(429).set('Retry-After', '60').json({ error: ReasonCode.RATE_LIMITED }); return;
        case 'conflict':
          res.status(409).json({ error: result.reason }); return;
      }
    } catch (err) {
      next(err);
    }
  });

  router.get('/:correlation_id/result', requireRole('agent'), async (req, res, next): Promise<void> => {
    if (!approvalService) {
      res.status(503).json({ error: 'APPROVAL_SERVICE_UNAVAILABLE' });
      return;
    }
    try {
      const correlationId = req.params['correlation_id'] as string;
      const actorId = req.identity.actorId;
      const result = await approvalService.getRunResult(correlationId, actorId);
      if (result.kind === 'not_found') {
        res.status(404).json({ error: 'NOT_FOUND' });
        return;
      }
      if (result.kind === 'unverified') {
        res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED });
        return;
      }
      const body: Record<string, unknown> = { state: result.state };
      if (result.reasonCode !== undefined) body['reason_code'] = result.reasonCode;
      if (result.rejectionNote !== undefined) body['rejection_note'] = result.rejectionNote;
      if (result.receipt !== undefined) body['receipt'] = result.receipt;
      if (result.receiptInvalid) body['receipt_invalid'] = true;
      if ('output' in result) body['output'] = result.output;
      if (result.outputUnavailable !== undefined) body['output_unavailable'] = result.outputUnavailable;
      if (result.failure !== undefined) {
        body['failure'] = {
          ...(result.failure.statusCode !== undefined ? { status_code: result.failure.statusCode } : {}),
          message: result.failure.message,
        };
      }
      res.setHeader('Cache-Control', 'no-store');
      res.json(body);
    } catch (err) {
      next(err);
    }
  });

  router.get('/:correlation_id/evidence', requireRole('approver'), async (req, res, next): Promise<void> => {
    if (!evidenceService) {
      res.status(503).json({ error: 'EVIDENCE_SERVICE_UNAVAILABLE' });
      return;
    }
    try {
      const correlationId = req.params['correlation_id'] as string;
      const exporterId = req.identity.actorId;
      const result = await evidenceService.getRunEvidence(correlationId, exporterId);
      if (result === null) {
        res.status(404).json({ error: 'NOT_FOUND' });
        return;
      }
      if (result === 'not_terminal') {
        res.status(409).json({ error: 'RUN_NOT_TERMINAL' });
        return;
      }
      if (result === 'unverified') {
        res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED });
        return;
      }
      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  return router;
}

function containsInvalidString(obj: Record<string, unknown>): boolean {
  const stack: unknown[] = [obj];
  while (stack.length) {
    const node = stack.pop();
    if (typeof node === 'string') {
      if (node.includes('\u0000') || !node.isWellFormed()) return true;
    } else if (node !== null && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (k.includes('\u0000') || !k.isWellFormed()) return true;
        stack.push(v);
      }
    }
  }
  return false;
}
