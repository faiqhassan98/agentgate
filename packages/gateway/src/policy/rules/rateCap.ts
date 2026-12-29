import type { PoolClient } from 'pg';
import { ReasonCode } from '@gateway/errors/codes';
import type { ActionClass } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';
import { READ_RATE_CAP } from '../limits';
import { coalesceNow } from '@gateway/db/time';
import { SafeMessageError } from '@gateway/logging/safeError';

/**
 * Read-only rate cap. Atomically increments the per-actor/tool/minute bucket and checks it.
 * Write/destructive calls always escalate already, so a rate cap could never change their outcome.
 * The upsert is inside the caller's transaction, so a rolled-back run does not consume quota.
 * window_start is derived from DB time (DATE_TRUNC to minute) so all instances agree.
 */
export async function rateCapRule(
  client: PoolClient,
  actorId: string,
  toolName: string,
  actionClass: ActionClass,
  clockOverride: Date | null,
): Promise<PolicyVerdict> {
  if (actionClass !== 'read') return { rule: 'rateCap', outcome: 'allow' };

  const { rows } = await client.query<{ action_count: number }>(
    `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
     VALUES ($1, $2, DATE_TRUNC('minute', ${coalesceNow('$3')}), 1)
     ON CONFLICT (actor_id, tool_name, window_start)
     DO UPDATE SET action_count = rate_cap.action_count + 1
     RETURNING action_count`,
    [actorId, toolName, clockOverride],
  );

  if (!rows[0]) throw new SafeMessageError('rate_cap upsert returned no rows');
  const count = rows[0].action_count;
  if (count > READ_RATE_CAP) {
    return { rule: 'rateCap', outcome: 'escalate', reason: ReasonCode.ESCALATED_RATE_CAP };
  }
  return { rule: 'rateCap', outcome: 'allow' };
}
