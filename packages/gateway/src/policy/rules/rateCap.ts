import type { PoolClient } from 'pg';
import { ReasonCode } from '@gateway/errors/codes';
import type { ActionClass } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';
import { RATE_CAPS } from '../limits';
import { coalesceNow } from '@gateway/db/time';

/**
 * Atomically increments the per-actor/tool/minute bucket and checks against the cap.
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
  const { rows } = await client.query<{ action_count: number }>(
    `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
     VALUES ($1, $2, DATE_TRUNC('minute', ${coalesceNow('$3')}), 1)
     ON CONFLICT (actor_id, tool_name, window_start)
     DO UPDATE SET action_count = rate_cap.action_count + 1
     RETURNING action_count`,
    [actorId, toolName, clockOverride],
  );

  if (!rows[0]) throw new Error('rate_cap upsert returned no rows');
  const count = rows[0].action_count;
  const cap = RATE_CAPS[actionClass];
  if (cap === undefined) throw new Error(`rateCapRule: no cap configured for actionClass '${actionClass}'`);
  if (count > cap) {
    return { rule: 'rateCap', outcome: 'escalate', reason: ReasonCode.ESCALATED_RATE_CAP };
  }
  return { rule: 'rateCap', outcome: 'allow' };
}
