import type { PoolClient } from 'pg';
import { ReasonCode } from '../../errors/codes';
import type { PolicyVerdict } from '../types';

interface CircuitRow {
  tripped: boolean;
  reset_at: Date | null;
}

/** Blocks if the circuit is tripped AND (reset_at IS NULL OR reset_at > now). */
export async function circuitBreakerRule(
  client: PoolClient,
  toolName: string,
  now: Date,
): Promise<PolicyVerdict> {
  const { rows } = await client.query<CircuitRow>(
    'SELECT tripped, reset_at FROM circuit_breaker WHERE tool_name = $1',
    [toolName],
  );
  if (!rows[0]) return { rule: 'circuitBreaker', outcome: 'allow' };
  const { tripped, reset_at } = rows[0];
  if (tripped && (reset_at === null || reset_at > now)) {
    return { rule: 'circuitBreaker', outcome: 'block', reason: ReasonCode.BLOCKED_CIRCUIT_OPEN };
  }
  return { rule: 'circuitBreaker', outcome: 'allow' };
}
