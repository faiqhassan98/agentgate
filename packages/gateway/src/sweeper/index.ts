import { performance } from 'node:perf_hooks';
import type { Pool, PoolClient } from 'pg';
import { connectFromPool, isUnavailableError } from '../db/pool';
import { applyEventTx } from '../state-machine/repository';
import type { RepoConfig } from '../state-machine/repository';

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
  rateCapPurged: number;
  runsPurged: number;
  errors: number;
  durationMs: number;
}

export function createSweeper(
  pool: Pool,
  config: SweeperConfig & RepoConfig,
): Sweeper {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopping = false;
  let stopResolve: (() => void) | null = null;
  let currentDelay = config.sweeperIntervalMs;
  let consecutiveFailures = 0;

  async function runOnce(): Promise<void> {
    const t0 = performance.now();
    const stats: CycleStats = { expired: 0, staled: 0, rateCapPurged: 0, runsPurged: 0, errors: 0, durationMs: 0 };

    try {
      stats.expired = await sweepExpiredApprovals(pool, config);
    } catch (err) {
      stats.errors++;
      logStep('sweepExpiredApprovals', err);
    }

    try {
      stats.staled = await sweepStaleExecuting(pool, config);
    } catch (err) {
      stats.errors++;
      logStep('sweepStaleExecuting', err);
    }

    try {
      stats.rateCapPurged = await purgeRateCap(pool, config.sweeperBatchSize);
    } catch (err) {
      stats.errors++;
      logStep('purgeRateCap', err);
    }

    try {
      stats.runsPurged = await purgeTerminalRuns(pool, config.retentionDays, config.sweeperBatchSize);
    } catch (err) {
      stats.errors++;
      logStep('purgeTerminalRuns', err);
    }

    stats.durationMs = Math.round(performance.now() - t0);
    console.log(JSON.stringify({ level: 'info', step: 'sweep_cycle', ...stats }));

    if (stats.errors > 0) {
      consecutiveFailures++;
      currentDelay = Math.min(currentDelay * 2, 60_000);
    } else {
      consecutiveFailures = 0;
      currentDelay = config.sweeperIntervalMs;
    }
  }

  function schedule(): void {
    if (stopping) {
      if (stopResolve) stopResolve();
      return;
    }
    timer = setTimeout(async () => {
      try {
        await runOnce();
      } finally {
        schedule();
      }
    }, currentDelay);
    if (timer.unref) timer.unref();
  }

  return {
    start() {
      // Jitter: delay first run by 0..50% of the interval
      const jitter = Math.floor(Math.random() * config.sweeperIntervalMs * 0.5);
      timer = setTimeout(async () => {
        try {
          await runOnce();
        } finally {
          schedule();
        }
      }, jitter);
      if (timer.unref) timer.unref();
    },

    stop(): Promise<void> {
      stopping = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      return new Promise(resolve => {
        stopResolve = resolve;
        resolve();
      });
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

// Exported for integration testing only — do not call from application code.
export async function sweepExpiredApprovals(pool: Pool, config: SweeperConfig & RepoConfig): Promise<number> {
  const client = await connectFromPool(pool);
  let expired = 0;
  try {
    await client.query('BEGIN');
    const { rows } = await client.query<{ id: string }>(
      `SELECT id FROM action_runs
       WHERE current_state = 'pending_approval'
         AND ttl_expires_at <= clock_timestamp()
       FOR UPDATE SKIP LOCKED
       LIMIT $1`,
      [config.sweeperBatchSize],
    );

    for (const row of rows) {
      await client.query('SAVEPOINT sp');
      try {
        const result = await applyEventTx(client, row.id, { type: 'expire' }, config);
        if (result.ok) {
          await client.query('RELEASE SAVEPOINT sp');
          expired++;
        } else {
          await client.query('ROLLBACK TO SAVEPOINT sp');
          await client.query('RELEASE SAVEPOINT sp');
        }
      } catch (err) {
        await client.query('ROLLBACK TO SAVEPOINT sp');
        await client.query('RELEASE SAVEPOINT sp');
        logStep('expire_run', err);
      }
    }

    await client.query('COMMIT');
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  } finally {
    client.release();
  }
  return expired;
}

export async function sweepStaleExecuting(pool: Pool, config: SweeperConfig & RepoConfig): Promise<number> {
  const client = await connectFromPool(pool);
  let staled = 0;
  try {
    await client.query('BEGIN');
    const { rows } = await client.query<{ id: string }>(
      `SELECT id FROM action_runs
       WHERE current_state = 'executing'
         AND updated_at <= clock_timestamp() - make_interval(secs => $1)
       FOR UPDATE SKIP LOCKED
       LIMIT $2`,
      [config.executingStaleSeconds, config.sweeperBatchSize],
    );

    for (const row of rows) {
      await client.query('SAVEPOINT sp');
      try {
        const result = await applyEventTx(client, row.id, { type: 'mark_stale' }, config);
        if (result.ok) {
          await client.query('RELEASE SAVEPOINT sp');
          staled++;
        } else {
          await client.query('ROLLBACK TO SAVEPOINT sp');
          await client.query('RELEASE SAVEPOINT sp');
        }
      } catch (err) {
        await client.query('ROLLBACK TO SAVEPOINT sp');
        await client.query('RELEASE SAVEPOINT sp');
        logStep('mark_stale_run', err);
      }
    }

    await client.query('COMMIT');
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  } finally {
    client.release();
  }
  return staled;
}

export async function purgeRateCap(pool: Pool, batchSize: number): Promise<number> {
  let total = 0;
  while (true) {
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

export async function purgeTerminalRuns(pool: Pool, retentionDays: number, batchSize: number): Promise<number> {
  let total = 0;
  while (true) {
    const { rows } = await pool.query<{ cnt: string }>(
      `WITH deleted AS (
         DELETE FROM action_runs
         WHERE id IN (
           SELECT id FROM action_runs
           WHERE current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
             AND COALESCE(retention_delete_at,
                          updated_at + make_interval(days => $1::integer))
                 <= clock_timestamp()
           LIMIT $2
         ) RETURNING 1
       ) SELECT count(*) AS cnt FROM deleted`,
      [retentionDays, batchSize],
    );
    const deleted = Number(rows[0]?.cnt ?? 0);
    total += deleted;
    if (deleted < batchSize) break;
  }
  return total;
}
