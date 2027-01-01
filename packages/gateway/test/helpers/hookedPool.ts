/**
 * A pool that shows each query to `hook` before sending it: the query waits for the
 * promise the hook returns, and fails with the error it throws. For tests that hold or
 * fail one query of a longer job.
 */
import { Client, Pool, type PoolConfig } from 'pg';

export interface HookedPool {
  pool: Pool;
  /** The text of every query sent, in order. */
  sent: string[];
  /** Queries not answered yet, the ones the hook holds included. */
  inFlight: () => number;
}

export function hookedPool(config: PoolConfig, hook: (sql: string) => Promise<void> | void): HookedPool {
  const sent: string[] = [];
  let inFlight = 0;
  class HookedClient extends Client {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    override query(...args: any[]): any {
      const real = super.query.bind(this) as unknown as (...a: unknown[]) => unknown;
      const text: unknown = args[0];
      if (typeof text !== 'string') return real(...args);
      const cb = args.find(a => typeof a === 'function') as ((err: Error | null, res?: unknown) => void) | undefined;
      inFlight++;
      const p = (async () => {
        await hook(text);
        sent.push(text);
        return real(...args.filter(a => typeof a !== 'function'));
      })().finally(() => { inFlight--; });
      if (!cb) return p;
      p.then(res => cb(null, res), (err: Error) => cb(err));
      return undefined;
    }
  }
  return { pool: new Pool({ ...config, Client: HookedClient } as PoolConfig), sent, inFlight: () => inFlight };
}
