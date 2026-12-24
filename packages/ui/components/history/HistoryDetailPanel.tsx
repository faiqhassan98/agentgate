'use client';

import useSWR from 'swr';
import { AuditTimeline, AuditTimelineSkeleton } from './AuditTimeline';
import { LoadError } from '@/components/ui/LoadError';
import { Badge } from '@/components/ui/Badge';
import { Panel } from '@/components/ui/Panel';
import { Skeleton } from '@/components/ui/Skeleton';
import { fetchRunAudit } from '@/lib/runAudit';
import { RISK_LABEL, RISK_TONE, stateLabel, stateTone } from '@/lib/runDisplay';
import type { HistoryRun } from './HistoryTable';

function formatTs(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

interface Props {
  run: HistoryRun;
  isOpen: boolean;
  onClose: () => void;
  /** Where focus goes when the panel closes (see useDialogFocus). */
  returnFocus?: () => HTMLElement | null;
}

const sectionLabel = 'mb-2 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle';

export function HistoryDetailPanel({ run, isOpen, onClose, returnFocus }: Props) {
  // Keyed by run: selecting another run starts from no data, so nothing from
  // the previous run (timeline or payload) can carry over.
  const { data: events, error, isLoading, mutate } = useSWR(
    ['run-audit', run.correlation_id],
    ([, id]: [string, string]) => fetchRunAudit(id),
    { revalidateOnFocus: false },
  );
  const proposedPayload = events?.find(e => e.event_type === 'proposed')?.payload_redacted ?? null;

  const outcome = <Badge tone={stateTone(run.current_state)}>{stateLabel(run.current_state)}</Badge>;

  return (
    <Panel
      open={isOpen}
      onClose={onClose}
      returnFocus={returnFocus}
      eyebrow={<><Badge tone={RISK_TONE[run.risk_tier]}>{RISK_LABEL[run.risk_tier]}</Badge>{outcome}</>}
      title={run.tool_name}
      subtitle={run.actor_id}
    >
      <div className="space-y-6 p-6">
        {/* Decision summary */}
        <div className="divide-y divide-line rounded-lg border border-line text-sm">
          <div className="flex items-center justify-between px-4 py-2.5">
            <span className="text-fg-muted">Outcome</span>
            {outcome}
          </div>
          <div className="flex items-center justify-between px-4 py-2.5">
            <span className="text-fg-muted">
              {run.current_state === 'approved' ? 'Approved by' : 'Decided at'}
            </span>
            <span className="max-w-[200px] truncate font-mono text-xs text-fg">
              {run.current_state === 'approved'
                ? (run.approved_by ?? '—')
                : <span title={run.updated_at}>{formatTs(run.updated_at)}</span>
              }
            </span>
          </div>
          {run.current_state === 'approved' && (
            <div className="flex items-center justify-between px-4 py-2.5">
              <span className="text-fg-muted">Approved at</span>
              <span className="text-xs tabular-nums text-fg" title={run.updated_at}>
                {formatTs(run.updated_at)}
              </span>
            </div>
          )}
        </div>

        {/* Redacted payload */}
        <div>
          <div className={sectionLabel}>
            Payload{' '}
            <span className="font-normal normal-case tracking-normal">(redacted — sensitive values HMAC-masked)</span>
          </div>
          {error ? (
            <p className="text-xs italic text-fg-muted">Unavailable — see the error below.</p>
          ) : isLoading || !events ? (
            <Skeleton className="h-20 w-full rounded-md" />
          ) : proposedPayload ? (
            <div>
              <pre className="overflow-x-auto rounded-md border border-line bg-surface-2 p-3 font-mono text-xs text-fg">
                {JSON.stringify(proposedPayload, null, 2)}
              </pre>
              <button
                type="button"
                onClick={() => void navigator.clipboard.writeText(JSON.stringify(proposedPayload, null, 2))}
                className="mt-2 rounded text-xs text-fg-muted underline underline-offset-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-surface motion-safe:transition-colors motion-safe:duration-150"
              >
                Copy JSON
              </button>
            </div>
          ) : (
            <p className="text-xs italic text-fg-muted">No payload recorded.</p>
          )}
        </div>

        {/* Audit timeline */}
        <div>
          <div className={sectionLabel}>Audit timeline</div>
          {error ? (
            <LoadError
              compact
              title="Couldn't load this run's audit trail"
              error={error}
              onRetry={() => void mutate()}
            />
          ) : isLoading || !events ? (
            <AuditTimelineSkeleton />
          ) : (
            <AuditTimeline events={events} />
          )}
        </div>
      </div>
    </Panel>
  );
}
