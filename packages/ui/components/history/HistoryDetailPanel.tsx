'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import useSWR from 'swr';
import { AuditTimeline, AuditTimelineSkeleton, stepTitle } from './AuditTimeline';
import { SchemaFieldRenderer } from '@/components/detail/SchemaFieldRenderer';
import { LoadError } from '@/components/ui/LoadError';
import { Badge } from '@/components/ui/Badge';
import { CopyButton } from '@/components/ui/CopyButton';
import { SafeText } from '@/components/ui/SafeText';
import { jsonForClipboard } from '@/lib/unsafeText';
import { Panel } from '@/components/ui/Panel';
import { Shimmer } from '@/components/ui/Shimmer';
import { fetchRunAudit, type RunAuditEvent } from '@/lib/runAudit';
import { formatDateTime } from '@/lib/datetime';
import type { HistoryRun } from '@/lib/historyRuns';
import { RISK_LABEL, RISK_TONE, stateLabel, stateTone } from '@/lib/runDisplay';
import { isPlainNavClick } from '@/lib/navClick';
import { useBrandLoader } from '@/components/brand/BrandLoaderProvider';
import { EvidenceSection } from './EvidenceSection';
import { ReceiptSection, canHaveReceipt } from './ReceiptSection';

interface Props {
  /** Latest copy of the run from the list (it may change state while open). */
  run: HistoryRun;
  isOpen: boolean;
  onClose: () => void;
  /** Where focus goes when the panel closes (see useDialogFocus). */
  returnFocus?: () => HTMLElement | null;
}

export const EXPORT_REFRESH_TRIES = 4;
export const EXPORT_REFRESH_GAP_MS = 600;

const sectionLabel = 'mb-2 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle';

function fromState(ev: RunAuditEvent): unknown {
  return (ev.metadata as { from?: unknown } | null)?.from;
}

/**
 * The event that decided the run: an approve or reject, the expiry, a policy
 * block, the policy allowing it outright, or a failure while it was pending.
 */
export function readDecision(events: RunAuditEvent[]): RunAuditEvent | null {
  return events.find(ev =>
    ev.event_type === 'approved' || ev.event_type === 'rejected' || ev.event_type === 'expired' || ev.event_type === 'blocked'
    || (ev.event_type === 'executing' && fromState(ev) === 'proposed')
    || (ev.event_type === 'failed' && fromState(ev) === 'pending_approval'),
  ) ?? null;
}

/** How execution ended, after the decision (executed, failed or outcome unknown). */
function readFinish(events: RunAuditEvent[], decision: RunAuditEvent | null): RunAuditEvent | null {
  const ends = events.filter(ev =>
    (ev.event_type === 'executed' || ev.event_type === 'failed' || ev.event_type === 'outcome_unknown')
    && ev !== decision && (decision === null || ev.seq_no > decision.seq_no));
  return ends[ends.length - 1] ?? null;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2.5">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

export function HistoryDetailPanel({ run, isOpen, onClose, returnFocus }: Props) {
  const pathname = usePathname();
  const { show: showLoader } = useBrandLoader();
  const auditHref = `/audit?correlation_id=${encodeURIComponent(run.correlation_id)}`;
  // Keyed by run and state: a state change while open (approved → executed)
  // reloads the trail; another run never shows this run's events.
  const { data: events, error, mutate } = useSWR(
    ['run-audit', run.correlation_id, run.current_state],
    ([, id]: [string, string, string]) => fetchRunAudit(id),
    { revalidateOnFocus: false },
  );

  const outcome = <Badge tone={stateTone(run.current_state)}>{stateLabel(run.current_state)}</Badge>;

  // The outcome can change while the panel is open (approved → executed or
  // failed). Say so in a region that is always present, not just swap the badge.
  const [outcomeNews, setOutcomeNews] = useState('');
  const seenState = useRef(run.current_state);
  useEffect(() => {
    if (seenState.current === run.current_state) return;
    seenState.current = run.current_state;
    setOutcomeNews(`Outcome changed to ${stateLabel(run.current_state)} while this panel was open.`);
  }, [run.current_state]);
  const decision = events ? readDecision(events) : null;
  const finish = events ? readFinish(events, decision) : null;
  const votes = events?.filter(e => e.event_type === 'quorum_vote').length ?? 0;
  const quorum = run.quorum_threshold ?? 1;
  const payload = events?.find(e => e.event_type === 'proposed')?.payload_redacted ?? null;
  const loading = events === undefined && !error;

  // evidence_exported is appended just after the gateway answers, so reload the
  // trail until the new event shows (a few tries, then give up quietly).
  async function refreshAfterExport() {
    const count = (list: RunAuditEvent[] | undefined) => list?.filter(e => e.event_type === 'evidence_exported').length ?? 0;
    const before = count(events);
    for (let i = 0; i < EXPORT_REFRESH_TRIES; i++) {
      try {
        if (count(await mutate()) > before) return;
      } catch { return; }
      await new Promise(r => setTimeout(r, EXPORT_REFRESH_GAP_MS));
    }
  }

  return (
    <Panel
      open={isOpen}
      onClose={onClose}
      returnFocus={returnFocus}
      eyebrow={<><Badge tone={RISK_TONE[run.risk_tier]}>{RISK_LABEL[run.risk_tier]}</Badge>{outcome}</>}
      title={<SafeText text={run.tool_name} />}
      subtitle={<SafeText text={run.actor_id} />}
    >
      {/* An empty live region takes no space: the element after it keeps its old spacing. */}
      <div data-history-panel={run.correlation_id} className="space-y-6 p-6 [&>[data-history-live]:empty+*]:!mt-0">
        <div role="status" data-history-live>
          {outcomeNews && (
            <p data-outcome-changed className="rounded-lg border border-line bg-surface-2 p-3 text-sm text-fg">{outcomeNews}</p>
          )}
        </div>
        {error ? (
          <LoadError compact title="Couldn’t load this run’s audit trail." error={error} onRetry={() => void mutate()}
            focusTarget={() => document.querySelector<HTMLElement>(`[data-history-panel="${run.correlation_id}"] [data-section="timeline"]`)} />
        ) : null}

        <section data-section="summary" aria-label="Summary">
          <dl className="divide-y divide-line rounded-lg border border-line text-sm">
            <Row label="Outcome">{outcome}</Row>
            <Row label="Target">
              {run.target
                ? <span className="break-all font-mono text-xs"><SafeText text={run.target} /></span>
                : <span className="text-fg-subtle">Not available</span>}
            </Row>
            <Row label="Decision">
              {loading ? <Shimmer className="ml-auto h-3.5 w-40" /> : decision ? (
                <span data-decision className="block text-xs">
                  <span className="font-medium"><SafeText text={stepTitle(decision)} /></span>
                  <span className="block tabular-nums text-fg-muted">
                    <time dateTime={decision.created_at}>{formatDateTime(decision.created_at)}</time>
                  </span>
                </span>
              ) : <span className="text-fg-subtle">Not recorded</span>}
            </Row>
            {finish && (
              <Row label="Finished">
                <span className="block text-xs">
                  <span className="font-medium">{stateLabel(finish.event_type)}</span>
                  <span className="block tabular-nums text-fg-muted">
                    <time dateTime={finish.created_at}>{formatDateTime(finish.created_at)}</time>
                  </span>
                </span>
              </Row>
            )}
            {quorum > 1 && (
              <Row label="Approvals">
                {loading ? <Shimmer className="ml-auto h-3.5 w-20" /> : <span className="text-xs">{votes} of {quorum}</span>}
              </Row>
            )}
            <Row label="Run ID">
              <span className="flex flex-wrap items-center justify-end gap-x-2">
                <code className="break-all font-mono text-xs">{run.correlation_id}</code>
                <CopyButton text={run.correlation_id} label="Copy run ID" />
              </span>
            </Row>
          </dl>
        </section>

        <section data-section="payload" aria-label="Payload">
          <h3 className={sectionLabel}>
            Payload <span className="font-normal normal-case tracking-normal">(redacted; sensitive values are masked)</span>
          </h3>
          {loading ? (
            <Shimmer className="h-20 w-full rounded-lg" />
          ) : payload ? (
            <>
              <SchemaFieldRenderer schema={{}} payload={payload} flagUnknown={false} />
              <div className="mt-2">
                {/* Hidden characters go on the clipboard as \uXXXX escapes: same value, nothing invisible pasted. */}
                <CopyButton text={jsonForClipboard(payload)} label="Copy payload JSON" />
              </div>
            </>
          ) : (
            <p className="text-xs italic text-fg-muted">{error ? 'Unavailable.' : 'No payload recorded.'}</p>
          )}
        </section>

        <section data-section="timeline" aria-label="Lifecycle" tabIndex={-1} className="rounded-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
          <h3 className={sectionLabel}>Lifecycle</h3>
          {events ? <AuditTimeline events={events} /> : loading ? <AuditTimelineSkeleton /> : null}
        </section>

        {canHaveReceipt(run) && (
          <ReceiptSection
            key={`receipt-${run.correlation_id}`}
            run={run}
            receiptWriteFailed={events?.some(e => e.event_type === 'receipt_write_failed') ?? false}
            auditEvents={events ?? null}
            sectionLabel={sectionLabel}
          />
        )}

        <EvidenceSection
          key={`evidence-${run.correlation_id}`}
          correlationId={run.correlation_id}
          state={run.current_state}
          onExported={() => void refreshAfterExport()}
          sectionLabel={sectionLabel}
        />

        <Link
          href={auditHref}
          onClick={(e) => { if (isPlainNavClick(e, auditHref, pathname)) showLoader(); }}
          className="inline-flex items-center gap-1.5 rounded text-sm font-medium text-brand-violet underline underline-offset-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
        >
          View in audit log
          <svg width="12" height="12" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M7 5h8v8M15 5 5 15" /></svg>
        </Link>
      </div>
    </Panel>
  );
}
