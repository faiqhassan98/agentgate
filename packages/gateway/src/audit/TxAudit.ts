import type { PoolClient } from 'pg';
import type { KeyRing } from '../config';
import type { Clock } from '../clock';
import { systemClock } from '../clock';
import type { AuditEventInput } from './chain';
import { appendAuditEvent } from './writer';

/**
 * Collects audit events during a transaction and flushes them all at once
 * just before COMMIT, so the audit_chain_head FOR UPDATE lock is held only
 * during the brief flush phase rather than from the first event write through
 * the entire policy evaluation and state transition.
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
  private readonly now: Date;

  constructor(clock: Clock = systemClock) {
    this.now = clock.now();
  }

  collect(input: AuditEventInput): void {
    this.pending.push(input);
  }

  async flush(client: PoolClient, keyRing: KeyRing<string>): Promise<void> {
    for (const input of this.pending) {
      await appendAuditEvent(client, input, keyRing, this.now);
    }
  }
}
