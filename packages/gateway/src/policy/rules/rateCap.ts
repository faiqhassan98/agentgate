import type { PoolClient } from 'pg';
import { ReasonCode } from '../../errors/codes';
import type { ActionClass } from '../../tools/registry';
import type { PolicyVerdict } from '../types';

const CAPS: Record<ActionClass, number> = {
  read: 100,
  write: 20,
  destructive: 5,
};

/**
 * Atomically increments the per-actor/tool/minute bucket and checks against the cap.
 * The upsert is inside the caller's transaction, so a rolled-back run does not consume quota.
 * now is used to derive the 1-minute bucket.
 */
export async function rateCapRule(
  client: PoolClient,
  actorId: string,
  toolName: string,
  actionClass: ActionClass,
  now: Date,
): Promise<PolicyVerdict> {
  // Truncate to 1-minute window in JS so the query uses a parameter, not DB NOW()
  const windowStart = new Date(Math.floor(now.getTime() / 60_000) * 60_000);

  const { rows } = await client.query<{ action_count: number }>(
    `INSERT INTO rate_cap (actor_id, tool_name, window_start, action_count)
     VALUES ($1, $2, $3, 1)
     ON CONFLICT (actor_id, tool_name, window_start)
     DO UPDATE SET action_count = rate_cap.action_count + 1
     RETURNING action_count`,
    [actorId, toolName, windowStart],
  );

  if (!rows[0]) throw new Error('rate_cap upsert returned no rows');
  const count = rows[0].action_count;
  if (count > CAPS[actionClass]) {
    return { rule: 'rateCap', outcome: 'escalate', reason: ReasonCode.ESCALATED_RATE_CAP };
  }
  return { rule: 'rateCap', outcome: 'allow' };
}
