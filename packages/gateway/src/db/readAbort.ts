/**
 * Giving up reads nobody waits for any more. A GET whose client has gone (the response
 * closed unfinished) would otherwise keep its place in the byte budget's queue and go on
 * loading, in front of requests that still have a reader.
 *
 * The request's signal travels with its async calls (src/middleware/abandonedReads.ts sets
 * it), and is looked at in two places: an ordinary load on the pool (src/db/byteBudget.ts),
 * which leaves the queue or doesn't start, and the loops of long reads (throwIfAbandoned).
 *
 * Nothing else is ever given up: only GETs have a signal; loads on a checked-out client
 * (a transaction, which may write) and urgent ones (the executor's) don't look at it; and
 * work that is shared, although a request started it, runs without it (shielded): the run
 * index's, and a hidden count other callers wait for too.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { SafeMessageError } from '../logging/safeError';

/** The request's client has gone: its read was given up. Not a failure (src/app.ts doesn't report it as one). */
export class ReadAbandonedError extends SafeMessageError {
  constructor() {
    super('the client closed the request; the read was given up');
    this.name = 'ReadAbandonedError';
  }
}

const signals = new AsyncLocalStorage<AbortSignal | undefined>();

/** Runs `fn`, and everything it starts, as part of a read that `signal` ends. */
export function withReadSignal<T>(signal: AbortSignal, fn: () => T): T {
  return signals.run(signal, fn);
}

/** Runs `fn` for everybody: the request that happens to start it can't end it. */
export function shielded<T>(fn: () => T): T {
  return signals.run(undefined, fn);
}

export function readSignal(): AbortSignal | undefined { return signals.getStore(); }

/** Between the steps of a long read. */
export function throwIfAbandoned(): void {
  if (readSignal()?.aborted) throw new ReadAbandonedError();
}
