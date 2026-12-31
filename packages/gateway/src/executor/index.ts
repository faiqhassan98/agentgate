import { performance } from 'node:perf_hooks';
import type { Pool } from 'pg';
import type { ToolCatalog } from '@gateway/tools/registry';
import type { GitHubConnector } from '@gateway/connectors/types';
import { claimAndRun, eligibleRuns, OutcomeQueue, type Eligible, type ExecutorConfig } from './worker';
import { isUnavailableError } from '@gateway/db/pool';
import { withUrgentLoads } from '@gateway/db/byteBudget';
import { logger } from '@gateway/logger';

export interface Executor {
  start(): void;
  stop(): Promise<void>;
}

export interface ExecutorCreateConfig extends ExecutorConfig {
  executorPollMs: number;
  executorBatchSize: number;
}

/** Longest wait between polls while the database is unavailable. */
export const EXECUTOR_MAX_BACKOFF_MS = 30_000;
/** On shutdown, how long to keep trying to record queued outcomes. */
export const EXECUTOR_SHUTDOWN_FLUSH_MS = 5_000;

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

export function createExecutor(
  pool: Pool,
  config: ExecutorCreateConfig,
  catalog: ToolCatalog,
  connector: GitHubConnector,
  opts: { shutdownFlushMs?: number } = {},
): Executor {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopping = false;
  let inFlight: Promise<void> | null = null;
  let delay = config.executorPollMs;
  let unavailableSince: number | null = null;
  const queue = new OutcomeQueue();
  /** Runs to leave alone until the given time (performance.now()): see claimAndRun's isolation. */
  const skipped = new Map<string, number>();

  /** Backs off while the database is unavailable; one log line when that starts and one when it ends. */
  function noteDatabase(available: boolean): void {
    if (available) {
      if (unavailableSince !== null) {
        logger.info({ step: 'executor', unavailable_ms: Math.round(performance.now() - unavailableSince) }, 'executor: database available again');
        unavailableSince = null;
      }
      delay = config.executorPollMs;
      return;
    }
    if (unavailableSince === null) {
      unavailableSince = performance.now();
      logger.warn({ step: 'executor' }, 'executor: database unavailable; backing off');
    }
    delay = Math.min(delay * 2, EXECUTOR_MAX_BACKOFF_MS);
  }

  async function runOnce(): Promise<void> {
    // Outcomes we already know come first. No new claims while the database is
    // unavailable. An outcome that keeps failing for another reason stays queued
    // (and is retried every poll) without stopping other runs from being executed.
    if (queue.size > 0 && (await queue.flush(pool, config, catalog)) === 'unavailable') {
      noteDatabase(false);
      return;
    }

    // Process up to batchSize runs per poll cycle, sequentially to bound DB load.
    // A run that hit an unexpected error is skipped (this poll, and for a while after).
    const now = performance.now();
    for (const [id, until] of skipped) if (until <= now) skipped.delete(id);
    const failedIds: string[] = [...skipped.keys()];
    const skip = (id: string, ms: number): void => { skipped.set(id, performance.now() + ms); };
    let available = true;
    // One walk per poll: the runs with a verified proposal (junk is skipped, and known
    // junk costs an index row). Claimed runs leave these states, so the list is reused.
    let eligible: Eligible;
    try {
      eligible = await eligibleRuns(pool, config, config.executorBatchSize + failedIds.length);
    } catch (err) {
      if (isUnavailableError(err)) { noteDatabase(false); return; }
      throw err;
    }
    for (let i = 0; i < config.executorBatchSize; i++) {
      if (stopping) break;
      try {
        const found = await claimAndRun(pool, config, catalog, connector, failedIds, queue, skip, eligible);
        if (!found) break;
      } catch (err) {
        if (isUnavailableError(err)) { available = false; break; }
        logger.error({ step: 'executor_claim_run', err }, 'executor: claim and run failed');
      }
    }
    noteDatabase(available);
  }

  function scheduleNext(): void {
    if (stopping) return;
    timer = setTimeout(() => {
      timer = null;
      inFlight = withUrgentLoads(runOnce) // its event loads go before ordinary requests' (src/db/byteBudget.ts)
        .catch((err: unknown) => { logger.error({ step: 'executor', err }, 'executor: poll failed'); })
        .finally(() => {
          inFlight = null;
          scheduleNext();
        });
    }, delay);
    if (timer.unref) timer.unref();
  }

  /** Shutdown: keep trying to record queued outcomes for a bounded time, then name what is left. */
  async function flushOnShutdown(): Promise<void> {
    const deadline = performance.now() + (opts.shutdownFlushMs ?? EXECUTOR_SHUTDOWN_FLUSH_MS);
    while (queue.size > 0) {
      const left = deadline - performance.now();
      if (left <= 0) break;
      await Promise.race([queue.flush(pool, config, catalog), sleep(left)]);
      if (queue.size > 0) await sleep(Math.min(250, Math.max(0, deadline - performance.now())));
    }
    if (queue.size > 0) {
      logger.warn({ step: 'executor_shutdown', run_ids: queue.runIds() },
        'executor: shutting down with outcomes not recorded; runs still executing under these claims will be marked outcome_unknown by the stale sweeper');
    }
  }

  return {
    start() {
      scheduleNext();
    },

    async stop(): Promise<void> {
      stopping = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (inFlight) await inFlight;
      await flushOnShutdown();
    },
  };
}
