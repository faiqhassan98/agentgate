import type { PoolClient } from 'pg';
import { ReasonCode } from '../../errors/codes';
import type { PolicyVerdict } from '../types';

const ESCALATION_CAP = 10;
const ESCALATION_WINDOW_MS = 5 * 60 * 1000;

const GRIND_CAP = 50;
const GRIND_WINDOW_MS = 10 * 60 * 1000;

/**
 * Dual-check rule.
 * Escalation cap: ≥10 escalated events / actor / 5 min → block BLOCKED_ESCALATION_CAP.
 * Grind cap:     >50 new action_runs  / actor / 10 min → block BLOCKED_IDEMPOTENCY_GRIND.
 *
 * Both run against the in-progress transaction, so the counts include the current run.
 * pg_advisory_xact_lock is held by the caller (engine.ts) before these queries run,
 * which serialises policy evaluation for the same actor.
 */
export async function escalationCapRule(
  client: PoolClient,
  actorId: string,
  now: Date,
): Promise<PolicyVerdict[]> {
  const verdicts: PolicyVerdict[] = [];

  const escalationWindowStart = new Date(now.getTime() - ESCALATION_WINDOW_MS);
  const { rows: escRows } = await client.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM audit_events
     WHERE actor_id = $1 AND event_type = 'escalated' AND created_at > $2`,
    [actorId, escalationWindowStart],
  );
  if (Number(escRows[0].cnt) >= ESCALATION_CAP) {
    verdicts.push({ rule: 'escalationCap', outcome: 'block', reason: ReasonCode.BLOCKED_ESCALATION_CAP });
  } else {
    verdicts.push({ rule: 'escalationCap', outcome: 'allow' });
  }

  const grindWindowStart = new Date(now.getTime() - GRIND_WINDOW_MS);
  const { rows: grindRows } = await client.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM action_runs
     WHERE actor_id = $1 AND created_at > $2`,
    [actorId, grindWindowStart],
  );
  if (Number(grindRows[0].cnt) > GRIND_CAP) {
    verdicts.push({ rule: 'grindCap', outcome: 'block', reason: ReasonCode.BLOCKED_IDEMPOTENCY_GRIND });
  } else {
    verdicts.push({ rule: 'grindCap', outcome: 'allow' });
  }

  return verdicts;
}
