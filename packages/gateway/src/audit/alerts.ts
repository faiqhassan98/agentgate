/**
 * Security alerts about audit rows: each one is logged once per process (a
 * junk row is reported once, not on every poll). Used by the audit writer,
 * the proofs (src/audit/proof.ts) and evidence export.
 */
import { logger } from '../logger';

/** Keys already reported. */
const alerted = new Set<string>();
const ALERT_MEMORY = 10_000;

/** Test-only: forget which rows were reported. */
export function resetAuditAlerts_TEST_ONLY(): void { alerted.clear(); }

/** Logs `fields` at error level with security: true, once per `key`. */
export function alertOnce(key: string, fields: Record<string, unknown>, msg: string): void {
  if (alerted.has(key)) return;
  if (alerted.size >= ALERT_MEMORY) alerted.clear();
  alerted.add(key);
  logger.error({ security: true, ...fields }, msg);
}

/** An audit event that didn't verify (its HMAC, or it can't be read at all): ignored, reported once. */
export function alertUnverified(site: string, e: { seqNo: number; eventType: unknown }, detail: string, runId?: string): void {
  alertOnce(`u:${e.seqNo}`, {
    step: 'audit_event_unverified', site, ...(runId !== undefined ? { runId } : {}),
    seqNo: e.seqNo, eventType: typeof e.eventType === 'string' ? e.eventType.slice(0, 64) : null, detail,
  }, 'audit event with an invalid HMAC or unreadable values ignored (not written by the gateway); run verify-chain');
}

/** Per read, at most this many audit_event_unverified lines; the rest are one count. */
export const ALERTS_PER_READ = 5;

/**
 * The unverified events of one read (one run's events, one export): the first
 * ALERTS_PER_READ are reported one by one (each once per process, as above),
 * the rest only counted, in one audit_event_unverified_more line from finish().
 * The same events read again report nothing new. A run with 100k junk events
 * would otherwise write 100k lines on every read.
 */
export class UnverifiedAlerts {
  private seen = 0;
  constructor(private readonly site: string, private readonly runId?: string) {}

  /** The run named is the reader's, or (a read over several runs) the one the event itself names. */
  add(e: { seqNo: number; eventType: unknown; actionRunId?: string | null }, detail: string): void {
    if (this.seen++ < ALERTS_PER_READ) alertUnverified(this.site, e, detail, this.runId ?? e.actionRunId ?? undefined);
  }

  finish(): void {
    const more = this.seen - ALERTS_PER_READ;
    this.seen = 0;
    if (more <= 0) return;
    alertOnce(`more:${this.site}:${this.runId ?? ''}:${more}`, {
      step: 'audit_event_unverified_more', site: this.site, ...(this.runId !== undefined ? { runId: this.runId } : {}), more,
    }, `${more} more audit events with an invalid HMAC or unreadable values ignored on this read (not written by the gateway); run verify-chain`);
  }
}
