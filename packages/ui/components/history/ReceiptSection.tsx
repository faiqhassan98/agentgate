'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { Badge, type BadgeTone } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { SafeText } from '@/components/ui/SafeText';
import { assertOk, FetchError, fetchJson } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { isGatewayUnreachable } from '@/lib/gatewayErrors';
import { keyFingerprint } from '@/lib/keyFingerprint';
import { isStoredReceipt, verifyReceipt, type CheckStatus, type Overall, type RunFacts, type StoredReceipt, type VerifyResult } from '@/lib/receiptVerify';
import type { RunAuditEvent } from '@/lib/runAudit';
import type { ReceiptKey } from '@/lib/system';

/**
 * Receipts are only written for a human approve or reject (not for a
 * PAYLOAD_HASH_MISMATCH rejection, auto-allowed runs, expiry or blocks).
 * decided_by from GET /runs is set exactly for those decisions.
 */
export function canHaveReceipt(run: { decided_by?: string | null }): boolean {
  return typeof run.decided_by === 'string' && run.decided_by.length > 0;
}

type State =
  | { kind: 'idle' }
  | { kind: 'loading' }
  | { kind: 'none'; signingConfigured: boolean }
  | { kind: 'done'; stored: StoredReceipt; result: VerifyResult }
  | { kind: 'error'; text: string };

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
  if (isGatewayUnreachable(err)) return 'Can’t reach the gateway, so the receipt can’t be loaded.';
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
  const [s, setS] = useState<State>({ kind: 'idle' });
  const headingId = `receipt-${run.correlation_id}`;

  async function check() {
    setS({ kind: 'loading' });
    try {
      const [res, keys] = await Promise.all([
        fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/receipt`, { cache: 'no-store' }),
        loadKeys(),
      ]);
      if (res.status === 404) {
        setS({ kind: 'none', signingConfigured: keys.length > 0 });
        return;
      }
      const body: unknown = await (await assertOk(res)).json();
      if (!isStoredReceipt(body)) {
        setS({ kind: 'error', text: 'The gateway’s answer wasn’t a receipt, so nothing was checked.' });
        return;
      }
      setS({ kind: 'done', stored: body, result: await verifyReceipt(body, keys, { ...run, audit_events: auditEvents }) });
    } catch (err) {
      setS({ kind: 'error', text: errorText(err) });
    }
  }

  return (
    <section data-section="receipt" aria-labelledby={headingId}>
      <h3 id={headingId} className={sectionLabel}>Approval receipt</h3>
      <div className="space-y-3">
        {s.kind !== 'done' && s.kind !== 'none' && (
          <>
            <p className="text-xs text-fg-muted">
              The gateway signs a receipt for each approve or reject. Checking it here reads the receipt and the gateway’s published keys;
              it writes nothing.
            </p>
            <Button size="sm" onClick={() => void check()} loading={s.kind === 'loading'} disabled={s.kind === 'loading'} data-receipt-verify>
              {s.kind === 'loading' ? 'Checking…' : 'Verify receipt'}
            </Button>
          </>
        )}

        <div role="status" aria-live="polite" data-receipt-status>
          {s.kind === 'error' && <p data-receipt-error className="text-xs text-danger">{s.text}</p>}

          {s.kind === 'none' && (
            <div data-receipt-none className="space-y-2 rounded-md bg-surface-2 px-3 py-2.5 text-xs text-fg">
              <p>
                No receipt is stored for this run. Runs decided before receipt signing was set up never get one, and a decision
                from the last few seconds may still be writing it.
              </p>
              {receiptWriteFailed && <p>The audit trail records that writing this run’s receipt failed.</p>}
              {!s.signingConfigured && <p className="text-fg-muted">This gateway has no receipt signing key configured right now.</p>}
              <Button size="sm" onClick={() => void check()}>Retry</Button>
            </div>
          )}

          {s.kind === 'done' && (
            <div data-receipt-result={s.result.overall} className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Badge tone={OVERALL[s.result.overall].tone} dot>{OVERALL[s.result.overall].label}</Badge>
                <Button size="sm" onClick={() => void check()}>Check again</Button>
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
              </dl>
              <p data-receipt-scope className="text-fg-muted">
                {s.result.overall === 'verified' ? 'This shows' : 'A pass would show'} that the key this gateway publishes
                as “<SafeText text={s.stored.receipt.key_id} />” signed this receipt, and that the receipt records this run, its binding hash, its decision
                and the audit event in this run’s trail that recorded the decision. It doesn’t show the gateway is honest: the key, the receipt
                and the audit trail all come from this gateway, so whoever controls it could sign a false receipt to match. Compare the key’s fingerprint with one you got another way (the{' '}
                <Link href="/system" className="underline underline-offset-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">System health</Link>{' '}
                page shows this gateway’s keys).
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
