import { performance } from 'node:perf_hooks';
import type { Pool, PoolClient } from 'pg';
import { connectFromPool, isUnavailableError } from '../db/pool';
import { applyEventTx } from '../state-machine/repository';
import type { RepoConfig } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';

export interface SweeperConfig {
  sweeperIntervalMs: number;
  sweeperBatchSize: number;
  executingStaleSeconds: number;
  retentionDays: number;
}

export interface Sweeper {
  start(): void;
  stop(): Promise<void>;
}

interface CycleStats {
  expired: number;
  staled: number;
  notExecuted: number;
  outputsPurged: number;
  rateCapPurged: number;
  runsPurged: number;
  errors: number;
  durationMs: number;
}

/** Max DELETE batches per purge step per cycle (prevents one purge from monopolising a cycle). */
const MAX_PURGE_BATCHES_PER_CYCLE = 20;

export function createSweeper(
  pool: Pool,
  config: SweeperConfig & RepoConfig,
): Sweeper {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopping = false;
  let inFlight: Promise<void> | null = null;
  let currentDelay = config.sweeperIntervalMs;

  const isStopping = (): boolean => stopping;

  async function runOnce(): Promise<void> {
    const t0 = performance.now();
    const stats: CycleStats = { expired: 0, staled: 0, notExecuted: 0, outputsPurged: 0, rateCapPurged: 0, runsPurged: 0, errors: 0, durationMs: 0 };

    if (!isStopping()) {
      try {
        stats.expired = await sweepExpiredApprovals(pool, config, isStopping);
      } catch (err) {
        stats.errors++;
        logStep('sweepExpiredApprovals', err);
      }
    }

    if (!isStopping()) {
      try {
        stats.notExecuted = await sweepNeverClaimed(pool, config, isStopping);
      } catch (err) {
        stats.errors++;
        logStep('sweepNeverClaimed', err);
      }
    }

    if (!isStopping()) {
      try {
        stats.staled = await sweepStaleExecuting(pool, config, isStopping);
      } catch (err) {
        stats.errors++;
        logStep('sweepStaleExecuting', err);
      }
    }

    if (!isStopping()) {
      try {
        stats.outputsPurged = await purgeExpiredOutputs(pool, config.sweeperBatchSize, isStopping);
      } catch (err) {
        stats.errors++;
        logStep('purgeExpiredOutputs', err);
      }
    }

    if (!isStopping()) {
      try {
        stats.rateCapPurged = await purgeRateCap(pool, config.sweeperBatchSize, isStopping);
      } catch (err) {
        stats.errors++;
        logStep('purgeRateCap', err);
      }
    }

    if (!isStopping()) {
      try {
        stats.runsPurged = await purgeTerminalRuns(pool, config.retentionDays, config.sweeperBatchSize, isStopping);
      } catch (err) {
        stats.errors++;
        logStep('purgeTerminalRuns', err);
      }
    }

    stats.durationMs = Math.round(performance.now() - t0);
    console.log(JSON.stringify({ level: 'info', step: 'sweep_cycle', ...stats }));

    if (stats.errors > 0) {
      currentDelay = Math.min(currentDelay * 2, 60_000);
    } else {
      currentDelay = config.sweeperIntervalMs;
    }
  }

  function scheduleNext(): void {
    if (stopping) return;
    timer = setTimeout(() => {
      timer = null;
      inFlight = runOnce().finally(() => {
        inFlight = null;
        scheduleNext();
      });
    }, currentDelay);
    if (timer.unref) timer.unref();
  }

  return {
    start() {
      const jitter = Math.floor(Math.random() * config.sweeperIntervalMs * 0.5);
      timer = setTimeout(() => {
        timer = null;
        inFlight = runOnce().finally(() => {
          inFlight = null;
          scheduleNext();
        });
      }, jitter);
      if (timer.unref) timer.unref();
    },

    stop(): Promise<void> {
      stopping = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      return inFlight ?? Promise.resolve();
    },
  };
}

function logStep(step: string, err: unknown): void {
  const e = err instanceof Error ? err : new Error(String(err));
  const isUnavail = isUnavailableError(err);
  console.log(JSON.stringify({
    level: isUnavail ? 'warn' : 'error',
    step,
    errName: e.name,
    errCode: (err as { code?: string }).code ?? null,
    message: e.message,
  }));
}

/**
 * Expire pending_approval runs whose TTL has passed.
 * Uses one short transaction per run so the audit chain-head lock is held only
 * during a single audit append, not for the full batch.
 */
export async function sweepExpiredApprovals(
  pool: Pool,
  config: SweeperConfig & RepoConfig,
  isStopping: () => boolean = () => false,
): Promise<number> {
  let expired = 0;
  const failedIds: string[] = [];

  for (let i = 0; i < config.sweeperBatchSize; i++) {
    if (isStopping()) break;

    let client: PoolClient;
    try {
      client = await connectFromPool(pool);
    } catch (err) {
      if (isUnavailableError(err)) break;
      throw err;
    }

    let rowId: string | null = null;
    try {
      await client.query('BEGIN');
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM action_runs
         WHERE current_state = 'pending_approval'
           AND ttl_expires_at <= clock_timestamp()
           AND NOT (id = ANY($1::uuid[]))
         FOR UPDATE SKIP LOCKED
         LIMIT 1`,
        [failedIds],
      );

      if (rows.length === 0) {
        await client.query('ROLLBACK');
        break;
      }
      rowId = rows[0]!.id;

      const result = await applyEventTx(
        client, rowId, { type: 'expire' }, config,
        { source: 'expiry_sweeper' },
      );
      if (result.ok) {
        await client.query('COMMIT');
        expired++;
      } else {
        await client.query('ROLLBACK');
        failedIds.push(rowId);
      }
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      if (rowId) failedIds.push(rowId);
      if (isUnavailableError(err)) break;
      logStep('expire_run', err);
    } finally {
      client.release();
    }
  }

  return expired;
}

/**
 * Fail executing runs the executor never claimed (execution_claimed_at IS NULL) once they are
 * stale: the connector was never called, so the outcome is known — nothing happened.
 *
 * Race-safe with the worker: both lock the row with FOR UPDATE SKIP LOCKED, and the worker sets
 * execution_claimed_at in the same transaction as its lock. If the worker holds the lock this
 * sweep skips the row; if the worker already committed, Postgres re-checks the WHERE clause on
 * the new row version while locking, so "execution_claimed_at IS NULL" no longer matches.
 */
export async function sweepNeverClaimed(
  pool: Pool,
  config: SweeperConfig & RepoConfig,
  isStopping: () => boolean = () => false,
): Promise<number> {
  let failed = 0;
  const failedIds: string[] = [];

  for (let i = 0; i < config.sweeperBatchSize; i++) {
    if (isStopping()) break;

    let client: PoolClient;
    try {
      client = await connectFromPool(pool);
    } catch (err) {
      if (isUnavailableError(err)) break;
      throw err;
    }

    let rowId: string | null = null;
    try {
      await client.query('BEGIN');
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM action_runs
         WHERE current_state = 'executing'
           AND execution_claimed_at IS NULL
           AND updated_at <= clock_timestamp() - make_interval(secs => $1)
           AND NOT (id = ANY($2::uuid[]))
         FOR UPDATE SKIP LOCKED
         LIMIT 1`,
        [config.executingStaleSeconds, failedIds],
      );

      if (rows.length === 0) {
        await client.query('ROLLBACK');
        break;
      }
      rowId = rows[0]!.id;

      const result = await applyEventTx(
        client, rowId, { type: 'execution_failed', error: 'never claimed by the executor' }, config,
        { source: 'stale_sweeper' },
        undefined, undefined,
        ReasonCode.NOT_EXECUTED,
      );
      if (result.ok) {
        await client.query('COMMIT');
        failed++;
      } else {
        await client.query('ROLLBACK');
        failedIds.push(rowId);
      }
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      if (rowId) failedIds.push(rowId);
      if (isUnavailableError(err)) break;
      logStep('not_executed_run', err);
    } finally {
      client.release();
    }
  }

  return failed;
}

/**
 * Mark long-running executing runs that the executor claimed as outcome_unknown.
 * Uses one short transaction per run.
 */
export async function sweepStaleExecuting(
  pool: Pool,
  config: SweeperConfig & RepoConfig,
  isStopping: () => boolean = () => false,
): Promise<number> {
  let staled = 0;
  const failedIds: string[] = [];

  for (let i = 0; i < config.sweeperBatchSize; i++) {
    if (isStopping()) break;

    let client: PoolClient;
    try {
      client = await connectFromPool(pool);
    } catch (err) {
      if (isUnavailableError(err)) break;
      throw err;
    }

    let rowId: string | null = null;
    try {
      await client.query('BEGIN');
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM action_runs
         WHERE current_state = 'executing'
           AND execution_claimed_at IS NOT NULL
           AND updated_at <= clock_timestamp() - make_interval(secs => $1)
           AND NOT (id = ANY($2::uuid[]))
         FOR UPDATE SKIP LOCKED
         LIMIT 1`,
        [config.executingStaleSeconds, failedIds],
      );

      if (rows.length === 0) {
        await client.query('ROLLBACK');
        break;
      }
      rowId = rows[0]!.id;

      const result = await applyEventTx(
        client, rowId, { type: 'mark_stale' }, config,
        { source: 'stale_sweeper' },
      );
      if (result.ok) {
        await client.query('COMMIT');
        staled++;
      } else {
        await client.query('ROLLBACK');
        failedIds.push(rowId);
      }
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      if (rowId) failedIds.push(rowId);
      if (isUnavailableError(err)) break;
      logStep('mark_stale_run', err);
    } finally {
      client.release();
    }
  }

  return staled;
}

/**
 * Drops expired tool output. Only the ciphertext and key id are cleared; result_expires_at is
 * kept so the API can still say the output expired. The API also checks expiry itself, so the
 * output stops being served on time even if this step lags.
 */
export async function purgeExpiredOutputs(
  pool: Pool,
  batchSize: number,
  isStopping: () => boolean = () => false,
): Promise<number> {
  let total = 0;
  for (let batch = 0; batch < MAX_PURGE_BATCHES_PER_CYCLE; batch++) {
    if (isStopping()) break;
    const { rowCount } = await pool.query(
      `UPDATE action_runs SET result_encrypted = NULL, result_key_id = NULL
       WHERE id IN (
         SELECT id FROM action_runs
         WHERE result_encrypted IS NOT NULL AND result_expires_at <= clock_timestamp()
         LIMIT $1
       )`,
      [batchSize],
    );
    const purged = rowCount ?? 0;
    total += purged;
    if (purged < batchSize) break;
  }
  return total;
}

export async function purgeRateCap(
  pool: Pool,
  batchSize: number,
  isStopping: () => boolean = () => false,
): Promise<number> {
  let total = 0;
  for (let batch = 0; batch < MAX_PURGE_BATCHES_PER_CYCLE; batch++) {
    if (isStopping()) break;
    const { rows } = await pool.query<{ cnt: string }>(
      `WITH deleted AS (
         DELETE FROM rate_cap
         WHERE (actor_id, tool_name, window_start) IN (
           SELECT actor_id, tool_name, window_start FROM rate_cap
           WHERE window_start < clock_timestamp() - interval '1 hour'
           LIMIT $1
         ) RETURNING 1
       ) SELECT count(*) AS cnt FROM deleted`,
      [batchSize],
    );
    const deleted = Number(rows[0]?.cnt ?? 0);
    total += deleted;
    if (deleted < batchSize) break;
  }
  return total;
}

export async function purgeTerminalRuns(
  pool: Pool,
  _retentionDays: number,
  batchSize: number,
  isStopping: () => boolean = () => false,
): Promise<number> {
  let total = 0;
  for (let batch = 0; batch < MAX_PURGE_BATCHES_PER_CYCLE; batch++) {
    if (isStopping()) break;
    const { rows } = await pool.query<{ cnt: string }>(
      `WITH deleted AS (
         DELETE FROM action_runs
         WHERE id IN (
           SELECT id FROM action_runs
           WHERE current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
             AND retention_delete_at <= clock_timestamp()
           LIMIT $1
         ) RETURNING 1
       ) SELECT count(*) AS cnt FROM deleted`,
      [batchSize],
    );
    const deleted = Number(rows[0]?.cnt ?? 0);
    total += deleted;
    if (deleted < batchSize) break;
  }
  return total;
}
