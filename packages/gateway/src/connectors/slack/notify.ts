import { logger } from '@gateway/logger';
import type { ActionClass } from '@gateway/tools/registry';
import { plain } from '@gateway/logging/serializeError';

export interface SlackNotifyConfig {
  botToken: string;
  channelId: string;
}

export interface PendingRunNotifyInfo {
  correlationId: string;
  toolName: string;
  actorId: string;
  actionClass: ActionClass;
  ttlExpiresAt: Date;
}

/**
 * Posts a Block Kit approval-request card to the notification channel.
 * Returns the message ts (used for future updates) or null on failure.
 * Fire-and-forget: callers should .catch(logger.error) the returned promise.
 */
export async function postPendingRun(
  cfg: SlackNotifyConfig,
  run: PendingRunNotifyInfo,
  publicUiUrl?: string,
): Promise<string | null> {
  const text = `Approval required: \`${run.toolName}\` by actor \`${run.actorId}\``;
  const blocks = buildPendingRunBlocks(run, publicUiUrl);

  try {
    const res = await fetch('https://slack.com/api/chat.postMessage', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        Authorization: `Bearer ${cfg.botToken}`,
      },
      body: JSON.stringify({ channel: cfg.channelId, text, blocks }),
    });
    const json = await res.json() as { ok: boolean; ts?: string; error?: string };
    if (!json.ok) {
      logger.warn({ slackError: plain(json.error) ?? '[not a plain code]', correlationId: run.correlationId }, 'slack: postPendingRun failed');
      return null;
    }
    return json.ts ?? null;
  } catch (err) {
    logger.warn({ err: err, correlationId: run.correlationId }, 'slack: postPendingRun: fetch failed');
    return null;
  }
}

/**
 * Destructive runs get no Approve/Reject buttons: they can only be decided in the UI,
 * and the Slack endpoint refuses to approve them as well.
 */
export function buildPendingRunBlocks(run: PendingRunNotifyInfo, publicUiUrl?: string): unknown[] {
  const expireSecs = Math.floor(run.ttlExpiresAt.getTime() / 1000);
  const destructive = run.actionClass === 'destructive';
  const header = destructive ? '*Approval required (destructive action)*' : '*Approval required*';
  const section = {
    type: 'section',
    text: {
      type: 'mrkdwn',
      text: `${header}\nTool: \`${run.toolName}\`\nActor: \`${run.actorId}\`\nExpires: <!date^${expireSecs}^{date_short_pretty} {time}|${run.ttlExpiresAt.toISOString()}>`,
    },
  };

  if (destructive) {
    if (publicUiUrl) {
      return [section, {
        type: 'actions',
        block_id: `agentgate:${run.correlationId}`,
        elements: [{
          type: 'button',
          text: { type: 'plain_text', text: 'Review in Pactra' },
          action_id: 'open_ui',
          url: `${publicUiUrl}/`,
        }],
      }];
    }
    return [section, {
      type: 'context',
      elements: [{ type: 'mrkdwn', text: 'Destructive actions can only be approved in the Pactra UI.' }],
    }];
  }

  return [section, {
    type: 'actions',
    block_id: `agentgate:${run.correlationId}`,
    elements: [
      {
        type: 'button',
        text: { type: 'plain_text', text: 'Approve' },
        style: 'primary',
        action_id: 'approve',
        value: run.correlationId,
      },
      {
        type: 'button',
        text: { type: 'plain_text', text: 'Reject' },
        style: 'danger',
        action_id: 'reject',
        value: run.correlationId,
      },
    ],
  }];
}

/**
 * Updates the original approval card to show quorum progress (vote recorded, not yet reached).
 * Fire-and-forget: callers should .catch(logger.warn) the returned promise.
 */
export async function updateMessageProgress(
  cfg: SlackNotifyConfig,
  messageTs: string,
  correlationId: string,
  approverId: string,
  votesSoFar: number,
  quorumThreshold: number,
): Promise<void> {
  const text = `:ballot_box_with_check: Vote recorded by \`${approverId}\` (${votesSoFar}/${quorumThreshold}) — correlation \`${correlationId}\``;
  try {
    const res = await fetch('https://slack.com/api/chat.update', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        Authorization: `Bearer ${cfg.botToken}`,
      },
      body: JSON.stringify({ channel: cfg.channelId, ts: messageTs, text, blocks: [] }),
    });
    const json = await res.json() as { ok: boolean; error?: string };
    if (!json.ok) {
      logger.warn({ slackError: plain(json.error) ?? '[not a plain code]', correlationId }, 'slack: updateMessageProgress failed');
    }
  } catch (err) {
    logger.warn({ err: err, correlationId }, 'slack: updateMessageProgress: fetch failed');
  }
}

/**
 * Updates the original approval card after a decision is made.
 * Fire-and-forget: callers should .catch(logger.warn) the returned promise.
 */
export async function updateMessage(
  cfg: SlackNotifyConfig,
  messageTs: string,
  correlationId: string,
  decision: 'approved' | 'rejected',
  approverId: string,
): Promise<void> {
  const icon = decision === 'approved' ? ':white_check_mark:' : ':x:';
  const verb = decision === 'approved' ? 'Approved' : 'Rejected';
  const text = `${icon} ${verb} by \`${approverId}\` — correlation \`${correlationId}\``;
  try {
    const res = await fetch('https://slack.com/api/chat.update', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        Authorization: `Bearer ${cfg.botToken}`,
      },
      body: JSON.stringify({ channel: cfg.channelId, ts: messageTs, text, blocks: [] }),
    });
    const json = await res.json() as { ok: boolean; error?: string };
    if (!json.ok) {
      logger.warn({ slackError: plain(json.error) ?? '[not a plain code]', correlationId }, 'slack: updateMessage failed');
    }
  } catch (err) {
    logger.warn({ err: err, correlationId }, 'slack: updateMessage: fetch failed');
  }
}
