import type { PoolClient } from 'pg';
import { ReasonCode } from '@gateway/errors/codes';
import type { PolicyVerdict } from '../types';
import { coalesceNow } from '@gateway/db/time';
import { alertOnce } from '@gateway/audit/alerts';
import { breakerBlocksSql, breakerIgnoredSql } from '@gateway/connectors/breakerRule';

/**
 * Blocks if the circuit is tripped and still running: reset_at > DB now.
 *
 * A trip the gateway writes ends CIRCUIT_BREAKER_RESET_SECONDS after it
 * starts. A trip with no reset_at, or one further ahead than `resetSecs`
 * (+ 2 s), was not written by this gateway (the database login can write the
 * table; migration 030 bounds it to one day): it is ignored, and reported once
 * per tool as a security alert, so such a row can't block a tool for good.
 * Every instance should use the same CIRCUIT_BREAKER_RESET_SECONDS. The rule
 * is shared with the executor and GET /circuit-breakers (connectors/breakerRule.ts).
 */
export async function circuitBreakerRule(
  client: PoolClient,
  toolName: string,
  clockOverride: Date | null,
  resetSecs: number,
): Promise<PolicyVerdict> {
  const now = coalesceNow('$2');
  const { rows } = await client.query<{ running: boolean; foreign: boolean }>(
    `SELECT ${breakerBlocksSql('circuit_breaker', now, '$3')} AS running,
            ${breakerIgnoredSql('circuit_breaker', now, '$3')} AS foreign
       FROM circuit_breaker
      WHERE tool_name = $1`,
    [toolName, clockOverride, resetSecs],
  );
  const row = rows[0];
  if (row?.foreign) {
    alertOnce(`breaker:${toolName}`, { step: 'breaker_row_ignored', toolName },
      'a circuit breaker trip the gateway did not write (no end, or one beyond CIRCUIT_BREAKER_RESET_SECONDS) was ignored');
    return { rule: 'circuitBreaker', outcome: 'allow' };
  }
  if (row?.running) {
    return { rule: 'circuitBreaker', outcome: 'block', reason: ReasonCode.BLOCKED_CIRCUIT_OPEN };
  }
  return { rule: 'circuitBreaker', outcome: 'allow' };
}
