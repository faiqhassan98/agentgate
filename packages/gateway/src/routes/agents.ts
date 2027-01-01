import express from 'express';
import { requireRole } from '../auth/middleware';
import { MAX_AGENT_WINDOW_COPIES, type EvidenceService } from '../services/EvidenceService';

const MAX_RANGE_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

export function agentsRouter(evidenceService: EvidenceService): express.Router {
  const router = express.Router();

  router.get('/:agent_id/evidence', requireRole('approver'), async (req, res, next): Promise<void> => {
    try {
      const agentId = req.params['agent_id'] as string;
      const fromStr = req.query['from'] as string | undefined;
      const toStr = req.query['to'] as string | undefined;

      if (!fromStr || !toStr) {
        const fields: string[] = [];
        if (!fromStr) fields.push('from');
        if (!toStr) fields.push('to');
        res.status(400).json({ error: 'MISSING_PARAM', fields });
        return;
      }

      const from = new Date(fromStr);
      const to = new Date(toStr);

      if (isNaN(from.getTime()) || isNaN(to.getTime())) {
        res.status(400).json({ error: 'INVALID_TIMESTAMP', message: 'from and to must be valid ISO-8601 timestamps' });
        return;
      }

      if (to <= from) {
        res.status(400).json({ error: 'INVALID_RANGE', message: 'to must be after from' });
        return;
      }

      if (to.getTime() - from.getTime() > MAX_RANGE_MS) {
        res.status(400).json({ error: 'RANGE_TOO_LARGE', message: 'range cannot exceed 30 days' });
        return;
      }

      const exporterId = req.identity.actorId;
      const result = await evidenceService.getAgentEvidence(agentId, from, to, exporterId);

      if (result === 'no_runs') {
        res.status(404).json({ error: 'NOT_FOUND', message: 'no runs found for agent in the specified range' });
        return;
      }
      if (typeof result === 'object' && !('runs' in result)) {
        // Runs are recorded for the agent, but the audit log proves none of them: said, not dropped.
        res.status(404).json({
          error: 'NOT_FOUND', message: 'no runs for agent in the specified range could be verified from the audit log',
          excluded_runs: result.excluded_runs,
        });
        return;
      }
      if (result === 'too_many_runs') {
        res.status(400).json({ error: 'RANGE_TOO_MANY_RUNS', message: 'more than 500 runs in range; narrow the time window' });
        return;
      }

      if (result === 'too_large') {
        res.status(400).json({
          error: 'EXPORT_TOO_LARGE',
          message: `the runs in range span more than ${MAX_AGENT_WINDOW_COPIES} audit events together; narrow the time window or export single runs`,
        });
        return;
      }

      res.json(result);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
