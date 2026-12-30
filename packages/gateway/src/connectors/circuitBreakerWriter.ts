import type { PoolClient } from 'pg';
import { SafeMessageError } from '../logging/safeError';

export interface BreakerWriteResult {
  nowTripped: boolean;
  errorCount: number;
}

/** error_count's ceiling (the database refuses more, migration 030): an increment never overflows. */
export const BREAKER_COUNT_MAX = 1000;

/**
 * Records a connector failure for toolName.
 *
 * Uses a two-step CTE so the new error_count is computed once in step 1
 * and reused to set tripped/tripped_at/reset_at in step 2 — avoids
 * repeating the CASE expression that the original single-UPDATE form required.
 *
 * Threshold: 5 errors within 60 s → trip.
 * On trip: reset_at = now + resetSecs (auto-reset, no half-open state).
 *
 * The row may hold values the gateway never writes (the database login can
 * write this table): step 1 starts a fresh window over a last_error_at ahead
 * of the clock, and re-arms a trip that has ended (reset_at passed) or could
 * not be the gateway's (no reset_at, or one further ahead than resetSecs), so
 * such a row can't keep the breaker from tripping. The count is capped at
 * BREAKER_COUNT_MAX.
 */
export async function recordConnectorFailure(
  client: PoolClient,
  toolName: string,
  resetSecs: number,
): Promise<BreakerWriteResult> {
  // Step 1: UPSERT error_count + last_error_at.
  // PostgreSQL data-modifying CTEs use the same snapshot, so a two-CTE approach
  // cannot see a row inserted in the same statement. Two separate queries within
  // the caller's transaction guarantee step 2 sees the row written in step 1.
  const fresh = `(circuit_breaker.last_error_at IS NULL
                  OR circuit_breaker.last_error_at < clock_timestamp() - interval '60s'
                  OR circuit_breaker.last_error_at > clock_timestamp() + interval '2s'
                  OR circuit_breaker.error_count NOT BETWEEN 0 AND ${BREAKER_COUNT_MAX})`;
  // Clear trip state when starting a fresh error window, or when the trip has
  // ended or isn't one the gateway wrote, so Step 2's NOT tripped check can re-arm it.
  const clearTrip = `(${fresh}
                      OR (circuit_breaker.tripped AND (circuit_breaker.reset_at IS NULL
                          OR circuit_breaker.reset_at <= clock_timestamp()
                          OR circuit_breaker.reset_at > clock_timestamp() + make_interval(secs => $2::int + 2))))`;
  const { rows: step1 } = await client.query<{ error_count: number; tripped: boolean }>(
    `INSERT INTO circuit_breaker (tool_name, error_count, last_error_at, tripped, tripped_at, reset_at)
     VALUES ($1, 1, clock_timestamp(), false, NULL, NULL)
     ON CONFLICT (tool_name) DO UPDATE SET
       error_count   = CASE WHEN ${fresh} THEN 1
                            ELSE LEAST(circuit_breaker.error_count + 1, ${BREAKER_COUNT_MAX}) END,
       last_error_at = clock_timestamp(),
       tripped       = CASE WHEN ${clearTrip} THEN false ELSE circuit_breaker.tripped END,
       tripped_at    = CASE WHEN ${clearTrip} THEN NULL ELSE circuit_breaker.tripped_at END,
       reset_at      = CASE WHEN ${clearTrip} THEN NULL ELSE circuit_breaker.reset_at END
     RETURNING error_count, tripped`,
    [toolName, resetSecs],
  );
  const step1Row = step1[0];
  if (!step1Row) throw new SafeMessageError('recordConnectorFailure: upsert returned no row', { toolName });
  const newCount = step1Row.error_count;

  // Step 2: set tripped/tripped_at/reset_at driven off the new count.
  const { rows: step2 } = await client.query<{ tripped: boolean; error_count: number }>(
    `UPDATE circuit_breaker SET
       tripped    = $2 >= 5 OR tripped,
       tripped_at = CASE WHEN $2 >= 5 AND NOT tripped THEN clock_timestamp() ELSE tripped_at END,
       reset_at   = CASE WHEN $2 >= 5 AND NOT tripped
                         THEN clock_timestamp() + make_interval(secs => $3::int)
                         ELSE reset_at END
     WHERE tool_name = $1
     RETURNING tripped, error_count`,
    [toolName, newCount, resetSecs],
  );
  const step2Row = step2[0];
  if (!step2Row) throw new SafeMessageError('recordConnectorFailure: update returned no row', { toolName });
  return { nowTripped: step2Row.tripped, errorCount: step2Row.error_count };
}
