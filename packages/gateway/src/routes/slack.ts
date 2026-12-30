import express from 'express';
import type { Pool } from 'pg';
import { logger } from '../logger';
import { verifySlackRequest } from '../connectors/slack/verify';
import { resolveApprover } from '../connectors/slack/mapping';
import { updateMessage, updateMessageProgress } from '../connectors/slack/notify';
import type { GatewayConfig, SlackConfig } from '../config';
import type { ApprovalService } from '../services/ApprovalService';

export function slackRouter(
  pool: Pool,
  config: GatewayConfig,
  slackCfg: SlackConfig,
  approvalService: ApprovalService,
): express.Router {
  const router = express.Router();

  // Capture raw bytes before any other body parser touches the stream — required
  // for Slack HMAC-SHA256 signature verification.
  router.use(express.raw({ type: 'application/x-www-form-urlencoded', limit: '10kb' }));

  router.post('/interactive', async (req, res, next): Promise<void> => {
    try {
      const rawBody = req.body as Buffer;
      const timestamp = req.headers['x-slack-request-timestamp'];
      const signature = req.headers['x-slack-signature'];

      if (typeof timestamp !== 'string' || typeof signature !== 'string') {
        res.status(400).json({ error: 'MISSING_SLACK_HEADERS' });
        return;
      }

      if (!verifySlackRequest(rawBody, timestamp, signature, slackCfg.signingSecret, slackCfg.signingSecretPrev)) {
        res.status(401).json({ error: 'INVALID_SLACK_SIGNATURE' });
        return;
      }

      const params = new URLSearchParams(rawBody.toString('utf8'));
      const payloadRaw = params.get('payload');
      if (!payloadRaw) {
        res.status(400).json({ error: 'MISSING_PAYLOAD' });
        return;
      }

      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(payloadRaw) as Record<string, unknown>;
      } catch {
        res.status(400).json({ error: 'INVALID_PAYLOAD' });
        return;
      }

      if (payload['type'] !== 'block_actions') {
        // Acknowledge unknown interaction types without acting.
        res.status(200).json({});
        return;
      }

      const actions = payload['actions'];
      if (!Array.isArray(actions) || actions.length === 0) {
        res.status(400).json({ error: 'MISSING_ACTIONS' });
        return;
      }

      const action = actions[0] as Record<string, unknown>;
      const actionId = action['action_id'];
      const correlationId = action['value'];

      // Link buttons ("Review in Pactra") still post an interaction; acknowledge without acting.
      if (actionId === 'open_ui') {
        res.status(200).json({});
        return;
      }

      if ((actionId !== 'approve' && actionId !== 'reject') || typeof correlationId !== 'string') {
        res.status(400).json({ error: 'UNKNOWN_ACTION' });
        return;
      }

      const userObj = payload['user'] as Record<string, unknown> | undefined;
      const slackUserId = typeof userObj?.['id'] === 'string' ? userObj['id'] : undefined;
      if (!slackUserId) {
        res.status(400).json({ error: 'MISSING_USER' });
        return;
      }

      const identityId = resolveApprover(slackCfg.approverMap, slackUserId);
      if (!identityId) {
        logger.warn({ slackUserId, correlationId }, 'slack: unmapped user attempted action');
        res.status(200).json({ text: 'You are not authorised to approve or reject actions.' });
        return;
      }

      // Per-approval identity validation — independent of the machine.ts backstop.
      const validApprover = await validateApproverIdentity(pool, config, identityId, slackUserId, correlationId);
      if (!validApprover) {
        res.status(200).json({ text: 'Your approver identity is not authorised or has been disabled.' });
        return;
      }

      // Fetch the stored binding hash — Slack approvers don't re-derive it manually.
      const { rows } = await pool.query<{ payload_hash: string; action_class: string }>(
        'SELECT payload_hash, action_class FROM action_runs WHERE correlation_id = $1',
        [correlationId],
      );
      if (!rows[0]) {
        res.status(200).json({ text: 'Run not found.' });
        return;
      }
      const bindingHash = rows[0].payload_hash;

      // Destructive actions need the UI's typed confirmation; Slack can only reject them.
      if (actionId === 'approve' && rows[0].action_class === 'destructive') {
        logger.warn({ identityId, correlationId }, 'slack: refused approve for destructive action');
        res.status(200).json({ text: 'Destructive actions can only be approved in the Pactra UI.' });
        return;
      }

      const messageTs = extractMessageTs(payload);
      const notifyCfg = { botToken: slackCfg.botToken, channelId: slackCfg.notificationChannelId };

      let decision: 'approved' | 'rejected';
      if (actionId === 'approve') {
        const result = await approvalService.approve({
          approverId: identityId,
          correlationId,
          bindingHash,
          via: 'slack',
        });
        switch (result.kind) {
          case 'approved':
            decision = 'approved';
            break;
          case 'vote_recorded':
            // Quorum not yet met — update card to show progress and ack.
            if (messageTs) {
              updateMessageProgress(notifyCfg, messageTs, correlationId, identityId, result.votesSoFar, result.quorumThreshold).catch((err: unknown) => {
                logger.warn({ err: err, correlationId }, 'slack: updateMessageProgress failed');
              });
            }
            res.status(200).json({ text: `Vote recorded (${result.votesSoFar}/${result.quorumThreshold}).` });
            return;
          case 'duplicate_vote':
            res.status(200).json({ text: 'You have already voted on this action.' });
            return;
          case 'self_approval_forbidden':
            res.status(200).json({ text: 'Self-approval is not permitted.' });
            return;
          case 'approval_expired':
            res.status(200).json({ text: 'This approval request has expired.' });
            return;
          case 'not_found':
            res.status(200).json({ text: 'Run not found.' });
            return;
          case 'unverified':
            res.status(200).json({ text: UNVERIFIED_TEXT });
            return;
          default:
            res.status(200).json({ text: `Could not approve: ${result.kind}` });
            return;
        }
      } else {
        const result = await approvalService.reject({
          approverId: identityId,
          correlationId,
          via: 'slack',
        });
        switch (result.kind) {
          case 'rejected':
            decision = 'rejected';
            break;
          case 'not_found':
            res.status(200).json({ text: 'Run not found.' });
            return;
          case 'unverified':
            res.status(200).json({ text: UNVERIFIED_TEXT });
            return;
          default:
            res.status(200).json({ text: `Could not reject: ${result.kind}` });
            return;
        }
      }

      // Fire-and-forget: update the original Slack card to show the decision.
      if (messageTs) {
        updateMessage(notifyCfg, messageTs, correlationId, decision, identityId).catch((err: unknown) => {
          logger.warn({ err: err, correlationId }, 'slack: updateMessage failed');
        });
      }

      res.status(200).json({ text: `Action ${decision}.` });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

/** AUDIT_PROOF_FAILED: the run isn't the one the gateway recorded. Nothing was decided. */
const UNVERIFIED_TEXT = 'This action could not be verified against the audit log, so nothing was decided. Do not act on it; tell your administrator.';

/**
 * Per-approval identity validation — runs before the machine.ts backstop.
 * Env mode: identity must equal the single configured approver ID.
 * Db mode: identity must have role='approver' and disabled_at IS NULL.
 */
async function validateApproverIdentity(
  pool: Pool,
  config: GatewayConfig,
  identityId: string,
  slackUserId: string,
  correlationId: string,
): Promise<boolean> {
  if (config.identityMode === 'env') {
    if (identityId !== config.approverId) {
      logger.warn({ identityId, approverId: config.approverId, slackUserId, correlationId },
        'slack: mapped identity is not the configured approver');
      return false;
    }
    return true;
  }

  // db mode: verify role and not disabled.
  const { rows } = await pool.query<{ role: string; disabled_at: Date | null }>(
    'SELECT role, disabled_at FROM identities WHERE id = $1',
    [identityId],
  );
  if (!rows[0]) {
    logger.warn({ identityId, slackUserId, correlationId }, 'slack: mapped identity not found in db');
    return false;
  }
  if (rows[0].role !== 'approver' || rows[0].disabled_at !== null) {
    logger.warn({ identityId, role: rows[0].role, disabledAt: rows[0].disabled_at, slackUserId, correlationId },
      'slack: mapped identity is not a valid active approver');
    return false;
  }
  return true;
}

function extractMessageTs(payload: Record<string, unknown>): string | null {
  const message = payload['message'] as Record<string, unknown> | undefined;
  if (typeof message?.['ts'] === 'string') return message['ts'];
  const container = payload['container'] as Record<string, unknown> | undefined;
  if (typeof container?.['message_ts'] === 'string') return container['message_ts'];
  return null;
}
