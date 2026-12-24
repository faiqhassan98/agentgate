import { logger } from '@gateway/logger';

export interface SlackNotifyConfig {
  botToken: string;
  channelId: string;
}

export interface PendingRunNotifyInfo {
  correlationId: string;
  toolName: string;
  actorId: string;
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
): Promise<string | null> {
  const expireSecs = Math.floor(run.ttlExpiresAt.getTime() / 1000);
  const text = `Approval required: \`${run.toolName}\` by actor \`${run.actorId}\``;
  const blocks = [
    {
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `*Approval required*\nTool: \`${run.toolName}\`\nActor: \`${run.actorId}\`\nExpires: <!date^${expireSecs}^{date_short_pretty} {time}|${run.ttlExpiresAt.toISOString()}>`,
      },
    },
    {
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
    },
  ];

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
      logger.warn({ slackError: json.error, correlationId: run.correlationId }, 'slack: postPendingRun failed');
      return null;
    }
    return json.ts ?? null;
  } catch (err) {
    logger.warn({ err: (err as Error).message, correlationId: run.correlationId }, 'slack: postPendingRun: fetch failed');
    return null;
  }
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
      logger.warn({ slackError: json.error, correlationId }, 'slack: updateMessageProgress failed');
    }
  } catch (err) {
    logger.warn({ err: (err as Error).message, correlationId }, 'slack: updateMessageProgress: fetch failed');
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
      logger.warn({ slackError: json.error, correlationId }, 'slack: updateMessage failed');
    }
  } catch (err) {
    logger.warn({ err: (err as Error).message, correlationId }, 'slack: updateMessage: fetch failed');
  }
}
