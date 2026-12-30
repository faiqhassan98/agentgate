import type { PoolClient } from 'pg';
import type { KeyRing } from '../config';
import type { Clock } from '../clock';
import type { AuditEventInput, ChainedEvent } from './chain';
import { batchFlush } from './writer';

/**
 * Collects audit events during a transaction and flushes them all at once
 * just before COMMIT, so the audit_chain_head FOR UPDATE lock is held only
 * during the brief flush phase rather than from the first event write through
 * the entire policy evaluation and state transition.
 *
 * The batch timestamp is taken at flush time (inside batchFlush, after the
 * head lock is acquired) from the injected Clock, so created_at is
 * non-decreasing in seq_no order even under concurrent flushes.
 *
 * Usage:
 *   const txAudit = new TxAudit(clock);
 *   txAudit.collect({ eventType: 'proposed', ... });
 *   txAudit.collect({ eventType: 'escalated', ... });
 *   await txAudit.flush(client, hmacKey);
 *   await client.query('COMMIT');
 *
 * On ROLLBACK the collected events are simply discarded — they were never
 * written, so no gap appears in the chain.
 */
export class TxAudit {
  private readonly pending: AuditEventInput[] = [];
  private readonly clock: Clock | undefined;

  /** clock is optional: omit in production (DB time), inject in tests only. */
  constructor(clock?: Clock) {
    this.clock = clock;
  }

  collect(input: AuditEventInput): void {
    this.pending.push(input);
  }

  /** Appends every collected event; returns them as written (seq order). */
  async flush(client: PoolClient, keyRing: KeyRing<string>): Promise<ChainedEvent[]> {
    return batchFlush(client, this.pending, keyRing, this.clock);
  }
}
