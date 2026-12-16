import type { PoolClient } from 'pg';
import { ReasonCode } from '@gateway/errors/codes';
import type { PolicyVerdict } from '../types';
import { coalesceNow } from '@gateway/db/time';

/** Blocks if the circuit is tripped AND (reset_at IS NULL OR reset_at > DB now). */
export async function circuitBreakerRule(
  client: PoolClient,
  toolName: string,
  clockOverride: Date | null,
): Promise<PolicyVerdict> {
  const { rows } = await client.query<{ tripped: boolean }>(
    `SELECT tripped FROM circuit_breaker
     WHERE tool_name = $1
       AND tripped = true
       AND (reset_at IS NULL OR reset_at > ${coalesceNow('$2')})`,
    [toolName, clockOverride],
  );
  if (rows[0]?.tripped) {
    return { rule: 'circuitBreaker', outcome: 'block', reason: ReasonCode.BLOCKED_CIRCUIT_OPEN };
  }
  return { rule: 'circuitBreaker', outcome: 'allow' };
}
