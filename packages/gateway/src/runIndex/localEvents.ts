/**
 * This instance's own audit events, as it writes them (src/audit/writer.ts):
 * the run index applies a state change its own instance committed without
 * waiting for its follower (which may be behind a backlog of junk events).
 *
 * The writer reports events inside the writing transaction, before COMMIT; the
 * index applies one only once it is stored with the same hash (so a rolled-back
 * transaction changes nothing): src/runIndex/index.ts, freshen().
 */
import type { ChainedEvent } from '../audit/chain';

type Sink = (events: readonly ChainedEvent[]) => void;
let sink: Sink | null = null;

/** Set by the gateway when it creates its run index (null: no index, e.g. a CLI). */
export function setLocalEventSink(fn: Sink | null): void {
  sink = fn;
}

/** Called by the audit writer with the events it just inserted. Never throws. */
export function noteWritten(events: readonly ChainedEvent[]): void {
  if (sink === null || events.length === 0) return;
  try { sink(events); } catch { /* a hint only: the follower and the refresh catch up */ }
}
