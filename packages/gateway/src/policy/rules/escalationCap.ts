import type { PoolClient } from 'pg';
import { ReasonCode } from '@gateway/errors/codes';
import type { PolicyVerdict } from '../types';
import { ESCALATION_CAP, ESCALATION_WINDOW_MS, GRIND_CAP, GRIND_WINDOW_MS } from '../limits';
import { windowStart } from '@gateway/db/time';
import type { ActionClass } from '@gateway/tools/registry';

/**
 * Dual-check rule.
 * Escalation cap: ≥10 escalated events / actor / 5 min → block BLOCKED_ESCALATION_CAP.
 * Grind cap:     >50 new write/destructive action_runs / actor / 10 min → block
 *                BLOCKED_IDEMPOTENCY_GRIND. Reads are exempt (READ_RATE_CAP bounds them).
 *
 * Both run against the in-progress transaction, so the counts include the current run.
 * Each count stops at the number that decides, and reads only the window (windowStart).
 *
 * PRECONDITION: caller MUST hold pg_advisory_xact_lock(hashtext(actorId)) before calling this
 * function, to serialise concurrent policy evaluations for the same actor. Without the lock,
 * two parallel requests could both read a count below the cap, both pass, and both commit
 * escalated events — letting the count exceed the threshold before either is blocked.
 */
export async function escalationCapRule(
  client: PoolClient,
  actorId: string,
  actionClass: ActionClass,
  clockOverride: Date | null,
): Promise<PolicyVerdict[]> {
  const verdicts: PolicyVerdict[] = [];

  const { rows: escRows } = await client.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM (
       SELECT FROM audit_events
        WHERE actor_id = $1 AND event_type = 'escalated'
          AND created_at > ${windowStart('$2', '$3')}
        ORDER BY created_at DESC LIMIT ${ESCALATION_CAP}) w`,
    [actorId, clockOverride, ESCALATION_WINDOW_MS / 1000],
  );
  if (Number(escRows[0]!.cnt) >= ESCALATION_CAP) {
    verdicts.push({ rule: 'escalationCap', outcome: 'block', reason: ReasonCode.BLOCKED_ESCALATION_CAP });
  } else {
    verdicts.push({ rule: 'escalationCap', outcome: 'allow' });
  }

  if (actionClass === 'read') {
    verdicts.push({ rule: 'grindCap', outcome: 'allow' });
    return verdicts;
  }

  // action_class || '': the same test, but the planner can't look the class up in its statistics.
  // For an agent whose runs are nearly all reads it would expect never to reach the LIMIT, and
  // could read the whole table instead of the index.
  const { rows: grindRows } = await client.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM (
       SELECT FROM action_runs
        WHERE actor_id = $1
          AND (action_class || '') <> 'read'
          AND created_at > ${windowStart('$2', '$3')}
        ORDER BY created_at DESC LIMIT ${GRIND_CAP + 1}) w`,
    [actorId, clockOverride, GRIND_WINDOW_MS / 1000],
  );
  if (Number(grindRows[0]!.cnt) > GRIND_CAP) {
    verdicts.push({ rule: 'grindCap', outcome: 'block', reason: ReasonCode.BLOCKED_IDEMPOTENCY_GRIND });
  } else {
    verdicts.push({ rule: 'grindCap', outcome: 'allow' });
  }

  return verdicts;
}
