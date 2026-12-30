import type { PoolClient } from 'pg';
import { ReasonCode } from '@gateway/errors/codes';
import type { ActionClass } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';
import { READ_RATE_CAP, RATE_COUNT_MAX } from '../limits';
import { coalesceNow } from '@gateway/db/time';
import { SafeMessageError } from '@gateway/logging/safeError';

/**
 * Read-only rate cap. Atomically increments the per-actor/tool/minute bucket and checks it.
 * Write/destructive calls always escalate already, so a rate cap could never change their outcome.
 * The upsert is inside the caller's transaction, so a rolled-back run does not consume quota.
 * window_start is derived from DB time (DATE_TRUNC to minute) so all instances agree.
 * The count is capped at RATE_COUNT_MAX (the database's bound, migration 030), and a value the
 * gateway never writes (negative, or above the cap) is overwritten, so a row the database login
 * left can't make the increment overflow.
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
     DO UPDATE SET action_count = CASE WHEN rate_cap.action_count < 0 THEN 1
                                       WHEN rate_cap.action_count >= ${RATE_COUNT_MAX} THEN ${RATE_COUNT_MAX}
                                       ELSE rate_cap.action_count + 1 END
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
