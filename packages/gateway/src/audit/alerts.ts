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
