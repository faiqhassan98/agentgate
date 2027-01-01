import { performance } from 'node:perf_hooks';
import type { Pool, PoolClient } from 'pg';
import { orderedScan } from '../db/orderedScan';
import { isUnavailableError, withClient } from '../db/pool';
import { applyEventTx, type ApplyResult } from '../state-machine/repository';
import type { RepoConfig } from '../state-machine/repository';
import { ReasonCode } from '../errors/codes';
import { logger } from '../logger';
import { repairMissingReceipts, type RepairContext } from '../receipt/repair';
import { walkVerified } from '../audit/proposals';
import type { RunIndex } from '../runIndex';

export interface SweeperConfig {
  sweeperIntervalMs: number;
  sweeperBatchSize: number;
  executingStaleSeconds: number;
  retentionDays: number;
  /** When set (receipt signing on), each cycle also signs the receipts missing for provable decisions. */
  receiptRepair?: RepairContext;
  /** The gateway's run index (src/runIndex): where to look for runs. Without one, the walk (tests). */
  runIndex?: RunIndex;
}

/**
 * The ids a sweep job looks at: the run index's hints (SQL then selects by the row's
 * state and times, with database time), or the walk without an index. Until the
 * index's first build is done: the ids found so far plus the walk.
 */
async function sweepIds(
  config: SweeperConfig & RepoConfig, job: 'expiry' | 'never_claimed' | 'stale_executing', walk: () => Promise<string[]>,
): Promise<string[]> {
  const idx = config.runIndex;
  if (!idx) return walk();
  await idx.freshen();
  const c = await idx.sweepCandidates(job, config.executingStaleSeconds);
  return idx.firstBuild ? [...new Set([...c, ...await walk()])] : c;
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
  receiptsRepaired: number;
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
    const stats: CycleStats = { expired: 0, staled: 0, notExecuted: 0, outputsPurged: 0, rateCapPurged: 0, runsPurged: 0, receiptsRepaired: 0, errors: 0, durationMs: 0 };

    const steps: Array<[string, () => Promise<void>]> = [
      ['sweepExpiredApprovals', async () => { stats.expired = await sweepExpiredApprovals(pool, config, isStopping); }],
      ['sweepNeverClaimed', async () => { stats.notExecuted = await sweepNeverClaimed(pool, config, isStopping); }],
      ['sweepStaleExecuting', async () => { stats.staled = await sweepStaleExecuting(pool, config, isStopping); }],
      ['repairMissingReceipts', async () => { stats.receiptsRepaired = (await repairMissingReceipts(pool, config.receiptRepair, config.sweeperBatchSize)).stored; }],
      ['purgeExpiredOutputs', async () => { stats.outputsPurged = await purgeExpiredOutputs(pool, config.sweeperBatchSize, isStopping); }],
      ['purgeRateCap', async () => { stats.rateCapPurged = await purgeRateCap(pool, config.sweeperBatchSize, isStopping); }],
      ['purgeTerminalRuns', async () => { stats.runsPurged = await purgeTerminalRuns(pool, config.retentionDays, config.sweeperBatchSize, isStopping); }],
    ];

    for (const [step, run] of steps) {
      if (isStopping()) break;
      try {
        await run();
      } catch (err) {
        stats.errors++;
        // Database unavailable: the remaining steps would fail the same way. One line, then back off.
        if (isUnavailableError(err)) {
          logger.warn({ step, err }, 'sweeper step failed: database unavailable; skipping the rest of this cycle');
          break;
        }
        logger.error({ step, err }, 'sweeper step failed');
      }
    }

    stats.durationMs = Math.round(performance.now() - t0);
    logger.info({ step: 'sweep_cycle', ...stats }, 'sweep cycle');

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

type RowOutcome = 'none_left' | 'applied' | 'not_applied' | 'error';

/**
 * One row per transaction: lock the next matching row (FOR UPDATE SKIP LOCKED),
 * apply one event, commit. Rows that could not be changed are skipped for the
 * rest of the call. A database outage is rethrown so the cycle backs off; any
 * other error on a row is logged and the row skipped.
 */
async function sweepRows(
  pool: Pool,
  batchSize: number,
  isStopping: () => boolean,
  rowStep: string,
  select: (client: PoolClient, failedIds: string[]) => Promise<string | null>,
  apply: (client: PoolClient, rowId: string) => Promise<ApplyResult>,
): Promise<number> {
  let done = 0;
  const failedIds: string[] = [];

  for (let i = 0; i < batchSize; i++) {
    if (isStopping()) break;
    const outcome = await withClient(pool, async (client): Promise<RowOutcome> => {
      let rowId: string | null = null;
      try {
        await client.query('BEGIN');
        rowId = await select(client, failedIds);
        if (rowId === null) {
          await client.query('ROLLBACK');
          return 'none_left';
        }
        const result = await apply(client, rowId);
        if (result.ok) {
          await client.query('COMMIT');
          return 'applied';
        }
        await client.query('ROLLBACK');
        failedIds.push(rowId);
        return 'not_applied';
      } catch (err) {
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        if (rowId) failedIds.push(rowId);
        if (isUnavailableError(err)) throw err;
        logger.error({ step: rowStep, err }, 'sweeper step failed');
        return 'error';
      }
    });
    if (outcome === 'none_left') break;
    if (outcome === 'applied') done++;
  }

  return done;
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
  // Only runs with a verified proposal (src/audit/proposals.ts): nothing is written for junk rows.
  // One walk per sweep, on the sweep's first connection.
  let ids: string[] | undefined;
  return sweepRows(pool, config.sweeperBatchSize, isStopping, 'expire_run',
    async (client, failedIds) => {
      ids ??= await sweepIds(config, 'expiry', () => walkVerified(client, config.auditHmacKeys, 'pending_approval',
        'AND ttl_expires_at <= clock_timestamp()', [], config.sweeperBatchSize, { site: 'expiry_sweeper' }));
      if (ids.length === 0) return null;
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM action_runs
         WHERE (current_state || '') = 'pending_approval' -- found by id only: ONLY_BY_ID in executor/worker.ts
           AND ttl_expires_at <= clock_timestamp()
           AND NOT (id = ANY($1::uuid[]))
           AND id = ANY($2::uuid[])
         FOR UPDATE SKIP LOCKED
         LIMIT 1`,
        [failedIds, ids],
      );
      return rows[0]?.id ?? null;
    },
    (client, rowId) => applyEventTx(client, rowId, { type: 'expire' }, config, { source: 'expiry_sweeper' }),
  );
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
  let ids: string[] | undefined;
  return sweepRows(pool, config.sweeperBatchSize, isStopping, 'not_executed_run',
    async (client, failedIds) => {
      ids ??= await sweepIds(config, 'never_claimed', () => walkVerified(client, config.auditHmacKeys, 'executing',
        'AND execution_claimed_at IS NULL AND updated_at <= clock_timestamp() - make_interval(secs => $3)', [config.executingStaleSeconds],
        config.sweeperBatchSize, { site: 'stale_sweeper' }));
      if (ids.length === 0) return null;
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM action_runs
         WHERE (current_state || '') = 'executing' -- found by id only: ONLY_BY_ID in executor/worker.ts
           AND execution_claimed_at IS NULL
           AND updated_at <= clock_timestamp() - make_interval(secs => $1)
           AND NOT (id = ANY($2::uuid[]))
           AND id = ANY($3::uuid[])
         FOR UPDATE SKIP LOCKED
         LIMIT 1`,
        [config.executingStaleSeconds, failedIds, ids],
      );
      return rows[0]?.id ?? null;
    },
    (client, rowId) => applyEventTx(
      client, rowId, { type: 'execution_failed', error: 'never claimed by the executor' }, config,
      { source: 'stale_sweeper' },
      undefined, undefined,
      ReasonCode.NOT_EXECUTED,
    ),
  );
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
  let ids: string[] | undefined;
  return sweepRows(pool, config.sweeperBatchSize, isStopping, 'mark_stale_run',
    async (client, failedIds) => {
      ids ??= await sweepIds(config, 'stale_executing', () => walkVerified(client, config.auditHmacKeys, 'executing',
        'AND execution_claimed_at IS NOT NULL AND updated_at <= clock_timestamp() - make_interval(secs => $3)', [config.executingStaleSeconds],
        config.sweeperBatchSize, { site: 'stale_sweeper' }));
      if (ids.length === 0) return null;
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM action_runs
         WHERE (current_state || '') = 'executing' -- found by id only: ONLY_BY_ID in executor/worker.ts
           AND execution_claimed_at IS NOT NULL
           AND updated_at <= clock_timestamp() - make_interval(secs => $1)
           AND NOT (id = ANY($2::uuid[]))
           AND id = ANY($3::uuid[])
         FOR UPDATE SKIP LOCKED
         LIMIT 1`,
        [config.executingStaleSeconds, failedIds, ids],
      );
      return rows[0]?.id ?? null;
    },
    (client, rowId) => applyEventTx(client, rowId, { type: 'mark_stale' }, config, { source: 'stale_sweeper' }),
  );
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
    const { rowCount } = await orderedScan(pool,
      `UPDATE action_runs SET result_encrypted = NULL, result_key_id = NULL
       WHERE id IN (
         SELECT id FROM action_runs
         WHERE result_encrypted IS NOT NULL AND result_expires_at <= clock_timestamp()
         ORDER BY result_expires_at LIMIT $1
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
           -- Old windows, and windows ahead of the clock: the gateway only writes the current
           -- minute (the database refuses later ones since migration 030; this clears any left).
           WHERE window_start < clock_timestamp() - interval '1 hour'
              OR window_start > clock_timestamp() + interval '1 minute'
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
    const { rowCount } = await orderedScan(pool,
      // In the order of action_runs_retention_due (migration 033). Each time is a scalar subquery: a bare
      // clock_timestamp() is volatile, so PostgreSQL couldn't use it to end the index scan, and would read the
      // whole index whenever fewer than $1 runs are due.
      // The second one is the database's minimum retention (migration 026): the delete trigger refuses younger
      // runs, and one refused row would fail the whole batch. Such runs are passed over, whatever their number.
      `DELETE FROM action_runs
       WHERE id IN (
         SELECT id FROM action_runs
         WHERE current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
           AND retention_delete_at <= (SELECT clock_timestamp())
           AND terminal_at <= (SELECT clock_timestamp() - make_interval(days => min_days) FROM retention_policy WHERE id = 1)
         ORDER BY retention_delete_at LIMIT $1
       )`,
      [batchSize],
    );
    const deleted = rowCount ?? 0;
    total += deleted;
    if (deleted < batchSize) break;
  }
  return total;
}
