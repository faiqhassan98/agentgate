import type { Pool } from 'pg';
import type { ToolCatalog } from '@gateway/tools/registry';
import type { GitHubConnector } from '@gateway/connectors/types';
import { claimAndRun, type ExecutorConfig } from './worker';
import { isUnavailableError } from '@gateway/db/pool';

export interface Executor {
  start(): void;
  stop(): Promise<void>;
}

export interface ExecutorCreateConfig extends ExecutorConfig {
  executorPollMs: number;
  executorBatchSize: number;
}

export function createExecutor(
  pool: Pool,
  config: ExecutorCreateConfig,
  catalog: ToolCatalog,
  connector: GitHubConnector,
): Executor {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopping = false;
  let inFlight: Promise<void> | null = null;

  async function runOnce(): Promise<void> {
    // Process up to batchSize runs per poll cycle, sequentially to bound DB load.
    const failedIds: string[] = [];
    for (let i = 0; i < config.executorBatchSize; i++) {
      if (stopping) break;
      try {
        const found = await claimAndRun(pool, config, catalog, connector, failedIds);
        if (!found) break;
      } catch (err) {
        if (isUnavailableError(err)) break;
        const msg = err instanceof Error ? err.message : String(err);
        console.log(JSON.stringify({ level: 'error', step: 'executor_claim_run', message: msg }));
      }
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
    }, config.executorPollMs);
    if (timer.unref) timer.unref();
  }

  return {
    start() {
      scheduleNext();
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
