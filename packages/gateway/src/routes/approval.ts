import express from 'express';
import { requireRole } from '../auth/middleware';
import { ReasonCode } from '../errors/codes';
import type { ApprovalService } from '../services/ApprovalService';

const REJECTION_NOTE_MAX = 500;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function approvalRouter(service: ApprovalService): express.Router {
  const router = express.Router();

  router.param('id', (_req, res, next, id: string) => {
    if (!UUID_RE.test(id)) {
      res.status(404).json({ error: 'NOT_FOUND' });
      return;
    }
    next();
  });

  router.get('/:id', requireRole('agent'), async (req, res, next): Promise<void> => {
    try {
      const result = await service.getStatus({
        actorId: req.identity.actorId,
        correlationId: req.params['id'] as string,
      });
      if (result.kind === 'not_found') { res.status(404).json({ error: 'NOT_FOUND' }); return; }
      if (result.kind === 'unverified') { res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED }); return; }
      res.status(200).json({
        status: result.status,
        correlation_id: result.correlationId,
        ttl_expires_at: result.ttlExpiresAt,
        approved: result.approved,
        ...(result.quorumThreshold !== undefined ? { quorum_threshold: result.quorumThreshold, votes_so_far: result.votesSoFar } : {}),
      });
    } catch (err) { next(err); }
  });

  router.get('/:id/detail', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const result = await service.getDetail({
        correlationId: req.params['id'] as string,
        approverId: req.identity.actorId,
      });
      switch (result.kind) {
        case 'not_found':
          res.status(404).json({ error: 'NOT_FOUND' }); return;
        case 'integrity_failed':
          res.status(409).json({ error: ReasonCode.PAYLOAD_INTEGRITY_FAILED }); return;
        case 'decrypt_error':
          res.status(500).json({ error: 'internal' }); return;
        case 'audit_error':
          res.status(503).set('Retry-After', '1').json({ error: 'internal' }); return;
        case 'unverified':
          res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED }); return;
        case 'found':
          res.setHeader('Cache-Control', 'no-store');
          res.status(200).json({
            payload: result.payload,
            binding_hash: result.bindingHash,
            catalog_version: result.catalogVersion,
            tool_name: result.toolName,
            action_class: result.actionClass,
            actor_id: result.actorId,
            ttl_expires_at: result.ttlExpiresAt,
            ...(result.quorumThreshold !== undefined ? {
              quorum_threshold: result.quorumThreshold,
              votes_so_far: result.votesSoFar,
              voted_approver_ids: result.votedApproverIds,
              has_voted: result.hasVoted,
            } : {}),
          });
      }
    } catch (err) { next(err); }
  });

  router.post('/:id/approve', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const bindingHash = (req.body as Record<string, unknown>)?.binding_hash;
      if (!bindingHash || typeof bindingHash !== 'string') {
        res.status(400).json({ error: 'MISSING_FIELD', field: 'binding_hash' }); return;
      }
      const normalizedHash = bindingHash.toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(normalizedHash)) {
        res.status(400).json({ error: 'INVALID_FIELD', field: 'binding_hash', detail: 'must be 64 hex chars' }); return;
      }

      const result = await service.approve({
        approverId: req.identity.actorId,
        correlationId: req.params['id'] as string,
        bindingHash: normalizedHash,
      });

      switch (result.kind) {
        case 'not_found':              res.status(404).json({ error: 'NOT_FOUND' }); return;
        case 'self_approval_forbidden': res.status(403).json({ error: ReasonCode.SELF_APPROVAL_FORBIDDEN }); return;
        case 'approval_expired':       res.status(409).json({ error: ReasonCode.APPROVAL_EXPIRED }); return;
        case 'payload_hash_mismatch':  res.status(409).json({ error: ReasonCode.PAYLOAD_HASH_MISMATCH }); return;
        case 'integrity_failed':       res.status(409).json({ error: ReasonCode.PAYLOAD_INTEGRITY_FAILED }); return;
        case 'catalog_changed':        res.status(409).json({ error: ReasonCode.CATALOG_CHANGED }); return;
        case 'outcome_unknown':        res.status(409).json({ error: ReasonCode.OUTCOME_UNKNOWN }); return;
        case 'conflict':               res.status(409).json({ error: result.reason }); return;
        case 'duplicate_vote':         res.status(409).json({ error: ReasonCode.DUPLICATE_VOTE }); return;
        case 'unverified':             res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED }); return;
        case 'vote_recorded':          res.status(202).json({ status: 'vote_recorded', votes_so_far: result.votesSoFar, quorum_threshold: result.quorumThreshold }); return;
        case 'approved':               res.status(200).json({ status: 'approved' }); return;
      }
    } catch (err) { next(err); }
  });

  router.post('/:id/reject', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      // req.body is undefined when no body is sent (Express 5).
      const rawNote = (req.body as Record<string, unknown> | undefined)?.rejection_note;
      let rejectionNote: string | undefined;
      if (rawNote !== undefined && rawNote !== null) {
        if (typeof rawNote !== 'string') {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'rejection_note' }); return;
        }
        const trimmed = rawNote.trim();
        if (trimmed.length > REJECTION_NOTE_MAX) {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'rejection_note', detail: `max ${REJECTION_NOTE_MAX} chars` }); return;
        }
        // Mirrors assertJsonbSafe so bad input is a 400, not a 500 from the audit writer.
        if (trimmed.includes('\u0000') || !trimmed.isWellFormed()) {
          res.status(400).json({ error: 'INVALID_FIELD', field: 'rejection_note' }); return;
        }
        if (trimmed.length > 0) rejectionNote = trimmed;
      }

      const result = await service.reject({
        approverId: req.identity.actorId,
        correlationId: req.params['id'] as string,
        rejectionNote,
      });
      switch (result.kind) {
        case 'not_found': res.status(404).json({ error: 'NOT_FOUND' }); return;
        case 'conflict':  res.status(409).json({ error: result.reason }); return;
        case 'unverified': res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED }); return;
        case 'rejected':  res.status(200).json({ status: 'rejected' }); return;
      }
    } catch (err) { next(err); }
  });

  router.get('/:id/receipt', async (req, res, next): Promise<void> => {
    try {
      const role = req.identity?.role;
      if (role !== 'agent' && role !== 'approver') {
        res.status(403).json({ error: 'Forbidden' }); return;
      }
      const result = await service.getReceipt(req.params['id'] as string);
      if (result.kind === 'not_found') {
        res.status(404).json({ error: 'NOT_FOUND' }); return;
      }
      if (result.kind === 'unverified') {
        res.status(409).json({ error: ReasonCode.AUDIT_PROOF_FAILED }); return;
      }
      if (result.kind === 'invalid') {
        // Stored rows name the decision, but none verifies with the gateway's keys (logged as receipt_invalid).
        res.status(409).json({ error: ReasonCode.RECEIPT_INVALID }); return;
      }
      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json(result.stored);
    } catch (err) { next(err); }
  });

  return router;
}
