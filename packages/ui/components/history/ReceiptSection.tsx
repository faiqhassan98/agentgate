'use client';

import Link from 'next/link';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Badge, type BadgeTone } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { SafeText } from '@/components/ui/SafeText';
import { assertOk, FetchError, fetchJson } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { cn } from '@/lib/cn';
import { focusEl, focusIsLost } from '@/lib/focus';
import { AUDIT_PROOF_TEXT, RECEIPT_INVALID_TEXT, isGatewayUnreachable } from '@/lib/gatewayErrors';
import { keyFingerprint } from '@/lib/keyFingerprint';
import { UNVERIFIED_FIELD_LABEL, isStoredReceipt, receiptOrigin, verifyReceipt, type CheckStatus, type Overall, type RunFacts, type StoredReceipt, type VerifyResult } from '@/lib/receiptVerify';
import type { RunAuditEvent } from '@/lib/runAudit';
import type { ReceiptKey } from '@/lib/system';

const origin = (stored: StoredReceipt) => receiptOrigin(stored.receipt);

/**
 * Receipts are only written for a human approve or reject (not for a
 * PAYLOAD_HASH_MISMATCH rejection, auto-allowed runs, expiry or blocks).
 * decided_by from GET /runs is set exactly for those decisions.
 */
export function canHaveReceipt(run: { decided_by?: string | null }): boolean {
  return typeof run.decided_by === 'string' && run.decided_by.length > 0;
}

/** The last check's outcome; null before the first one. */
type Result =
  | { kind: 'none'; signingConfigured: boolean }
  | { kind: 'done'; stored: StoredReceipt; result: VerifyResult }
  | { kind: 'error'; text: string };

/** One line for screen readers; the full breakdown stays out of the live region. */
function summary(r: Result, at: number): string {
  const when = ` Checked at ${formatDateTime(new Date(at))}.`;
  if (r.kind === 'none') return `No receipt is stored for this run.${when}`;
  if (r.kind === 'error') return `${r.text}${when}`;
  const n = r.result.checks.length;
  const passed = r.result.checks.filter(c => c.status === 'pass').length;
  const failed = r.result.checks.filter(c => c.status === 'fail').length;
  return `${OVERALL[r.result.overall].label}: ${passed} of ${n} checks passed${failed > 0 ? `, ${failed} failed` : ''}.${when}`;
}

const OVERALL: Record<Overall, { label: string; tone: BadgeTone }> = {
  verified: { label: 'Receipt verified', tone: 'success' },
  failed: { label: 'Verification failed', tone: 'danger' },
  cant_verify: { label: 'Can’t verify here', tone: 'warning' },
};

const STATUS: Record<CheckStatus, { label: string; tone: BadgeTone }> = {
  pass: { label: 'Pass', tone: 'success' },
  fail: { label: 'Fail', tone: 'danger' },
  unavailable: { label: 'Couldn’t check', tone: 'warning' },
  not_checked: { label: 'Not checked', tone: 'neutral' },
};

async function loadKeys(): Promise<ReceiptKey[]> {
  const body = await fetchJson<{ keys?: ReceiptKey[] }>('/api/receipt-keys');
  return Array.isArray(body.keys) ? body.keys : [];
}

function errorText(err: unknown): string {
  if (err instanceof FetchError && err.sessionEnded) return 'Your session has ended. Sign in again to check the receipt.';
  if (err instanceof FetchError && err.code === 'GATEWAY_AUTH_FAILED') return 'The gateway didn’t accept the UI’s credentials, so the receipt can’t be loaded. Check APPROVER_TOKEN in the UI’s settings.';
  if (err instanceof FetchError && err.status === 429) return 'The gateway is busy, so the receipt wasn’t loaded. Try again in a moment.';
  if (isGatewayUnreachable(err)) return 'Can’t reach the gateway, so the receipt can’t be loaded.';
  if (err instanceof FetchError && err.code === 'RECEIPT_INVALID') return RECEIPT_INVALID_TEXT;
  if (err instanceof FetchError && err.code === 'AUDIT_PROOF_FAILED') return AUDIT_PROOF_TEXT;
  if (err instanceof FetchError) return `Couldn’t load the receipt (${err.code ?? `HTTP ${err.status}`}).`;
  return 'Couldn’t load the receipt.';
}

function Fingerprint({ pem }: { pem: string }) {
  const [fp, setFp] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    keyFingerprint(pem).then(v => { if (live) setFp(v); }, () => { if (live) setFp(null); });
    return () => { live = false; };
  }, [pem]);
  if (fp === undefined) return null;
  if (fp === null) return <span className="text-fg-muted">can’t be computed here</span>;
  return <code data-receipt-key-fingerprint className="break-words font-mono">SHA-256 {fp}</code>;
}

interface Props {
  run: RunFacts & { decided_by?: string | null };
  /** The run's audit trail, if loaded: a receipt_write_failed event explains a missing receipt. */
  receiptWriteFailed: boolean;
  /** The run's audit trail if loaded (null = not loaded): the receipt's audit event is checked against it. */
  auditEvents: readonly RunAuditEvent[] | null;
  sectionLabel: string;
}

/** "Verify receipt": loads the stored receipt and checks it in this browser, on click only. */
export function ReceiptSection({ run, receiptWriteFailed, auditEvents, sectionLabel }: Props) {
  // The last result stays on screen (marked as from an earlier check) while a
  // re-check runs, and its button stays mounted and focused. A failed re-check
  // replaces it, so an old "verified" never looks current.
  const [s, setS] = useState<Result | null>(null);
  const [checking, setChecking] = useState(false);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  /** The run's state when the shown result was checked: if it has changed since, say so. */
  const [stateAtCheck, setStateAtCheck] = useState<string | null>(null);
  const guard = useRef(false);
  const sectionRef = useRef<HTMLElement>(null);
  const headingId = `receipt-${run.correlation_id}`;

  async function check() {
    if (guard.current) return;
    guard.current = true;
    setChecking(true);
    let next: Result;
    try {
      const [res, keys] = await Promise.all([
        fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/receipt`, { cache: 'no-store' }),
        loadKeys(),
      ]);
      if (res.status === 404) {
        next = { kind: 'none', signingConfigured: keys.length > 0 };
      } else {
        const body: unknown = await (await assertOk(res)).json();
        next = isStoredReceipt(body)
          ? { kind: 'done', stored: body, result: await verifyReceipt(body, keys, { ...run, audit_events: auditEvents }) }
          : { kind: 'error', text: 'The gateway’s answer wasn’t a receipt, so nothing was checked.' };
      }
    } catch (err) {
      next = { kind: 'error', text: errorText(err) };
    }
    setS(next);
    setCheckedAt(Date.now());
    setStateAtCheck(run.current_state);
    setChecking(false);
    guard.current = false;
  }

  // The result may swap the block the pressed button was in (Verify → the
  // result's Check again, or back after a failed re-check): keep focus on this
  // section's action button rather than losing it.
  useLayoutEffect(() => {
    if (checkedAt === null || !focusIsLost()) return;
    focusEl(sectionRef.current?.querySelector<HTMLElement>('[data-receipt-action]'));
  }, [checkedAt]);

  const shown = s?.kind ?? null;
  const announce = checking ? 'Checking the receipt…' : s && checkedAt !== null ? summary(s, checkedAt) : '';

  return (
    <section ref={sectionRef} data-section="receipt" aria-labelledby={headingId}>
      <h3 id={headingId} className={sectionLabel}>Approval receipt</h3>
      <div className="space-y-3">
        {shown !== 'done' && shown !== 'none' && (
          <>
            <p className="text-xs text-fg-muted">
              The gateway signs a receipt for each approve or reject. Checking it here reads the receipt and the gateway’s published keys;
              it writes nothing.
            </p>
            <Button size="sm" onClick={() => void check()} loading={checking} data-receipt-verify data-receipt-action>
              {checking ? 'Checking…' : 'Verify receipt'}
            </Button>
          </>
        )}

        <p role="status" className="sr-only" data-receipt-announce>{announce}</p>

        {checkedAt !== null && (
          <p data-receipt-checked-at className="text-xs text-fg-muted">
            {checking
              ? <>Checking again… The result below is from the check at <time dateTime={new Date(checkedAt).toISOString()}>{formatDateTime(new Date(checkedAt))}</time>.</>
              : <>Last checked at <time dateTime={new Date(checkedAt).toISOString()}>{formatDateTime(new Date(checkedAt))}</time>.</>}
            {!checking && stateAtCheck !== null && stateAtCheck !== run.current_state && (
              <span data-receipt-before-change> Checked before the run’s outcome changed: check again to verify against the current record.</span>
            )}
          </p>
        )}

        <div data-receipt-status data-stale={checking || undefined} aria-busy={checking || undefined}
          className={cn(checking && shown !== 'error' && 'opacity-60')}>
          {s?.kind === 'error' && <p data-receipt-error className="text-xs text-danger">{s.text}</p>}

          {s?.kind === 'none' && (
            <div data-receipt-none className="space-y-2 rounded-md bg-surface-2 px-3 py-2.5 text-xs text-fg">
              <p>
                No receipt is stored for this run. Runs decided before receipt signing was set up never get one, and a decision
                from the last few seconds may still be writing it.
              </p>
              {receiptWriteFailed && <p>The audit trail records that writing this run’s receipt failed.</p>}
              {!s.signingConfigured && <p className="text-fg-muted">This gateway has no receipt signing key configured right now.</p>}
              <Button size="sm" onClick={() => void check()} loading={checking} data-receipt-action>{checking ? 'Checking…' : 'Retry'}</Button>
            </div>
          )}

          {s?.kind === 'done' && (
            <div data-receipt-result={s.result.overall} className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Badge tone={OVERALL[s.result.overall].tone} dot>{OVERALL[s.result.overall].label}</Badge>
                <Button size="sm" onClick={() => void check()} loading={checking} data-receipt-action>{checking ? 'Checking…' : 'Check again'}</Button>
              </div>
              <ul className="divide-y divide-line rounded-lg border border-line">
                {s.result.checks.map(c => (
                  <li key={c.id} data-receipt-check={c.id} data-status={c.status} className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1 px-3 py-2">
                    <div className="min-w-0 flex-1">
                      <p className="font-medium text-fg">{c.label}</p>
                      <p className="text-fg-muted"><SafeText text={c.detail} /></p>
                    </div>
                    <Badge tone={STATUS[c.status].tone}>{STATUS[c.status].label}</Badge>
                  </li>
                ))}
              </ul>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-fg">
                <dt className="text-fg-muted">Decided</dt>
                <dd><time dateTime={s.stored.receipt.decided_at}>{formatDateTime(s.stored.receipt.decided_at)}</time></dd>
                <dt className="text-fg-muted">Key</dt>
                <dd className="min-w-0">
                  <code className="font-mono"><SafeText text={s.stored.receipt.key_id} /></code>
                  {s.result.key && <span className="block"><Fingerprint pem={s.result.key.public_key_pem} /></span>}
                </dd>
                <dt className="text-fg-muted">Audit event</dt>
                <dd className="tabular-nums">#{s.stored.receipt.audit_seq_no}</dd>
                <dt className="text-fg-muted">Signed</dt>
                <dd data-receipt-origin={origin(s.stored).repairedAt ? 'repaired' : 'decision'}>
                  {origin(s.stored).repairedAt
                    ? <>Later, by receipt repair, at <time dateTime={origin(s.stored).repairedAt!}>{formatDateTime(origin(s.stored).repairedAt!)}</time>. The receipt wasn’t written at decision time; repair signed it after checking the decision against the audit log.</>
                    : 'At decision time'}
                </dd>
              </dl>
              {origin(s.stored).unverified.length > 0 && (
                <p data-receipt-unverified className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-fg">
                  Backfilled by an operator for a decision made while receipt signing was off. These fields were copied from the run’s record and
                  aren’t proven by the audit log:{' '}
                  <SafeText text={origin(s.stored).unverified.map(f => UNVERIFIED_FIELD_LABEL[f] ?? f).join(', ')} />.
                </p>
              )}
              {!s.result.key ? (
                // Nothing here was checked against a published key, so the "what a pass shows" text doesn't apply.
                <p data-receipt-scope="no-key" className="text-fg-muted">
                  The gateway doesn’t publish a key with this ID, so this receipt can’t be checked here.
                </p>
              ) : (
              <p data-receipt-scope className="text-fg-muted">
                {s.result.overall === 'verified' ? 'This shows' : 'A pass would show'} that the key this gateway publishes
                as “<SafeText text={s.stored.receipt.key_id} />” signed this receipt, and that the receipt records this run, its binding hash, its decision
                and the audit event in this run’s trail that recorded the decision. It doesn’t show the gateway is honest: the key, the receipt
                and the audit trail all come from this gateway, so whoever controls it could sign a false receipt to match. Compare the key’s fingerprint with one you got another way (the{' '}
                <Link href="/system" className="underline underline-offset-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">System health</Link>{' '}
                page shows this gateway’s keys).
              </p>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
