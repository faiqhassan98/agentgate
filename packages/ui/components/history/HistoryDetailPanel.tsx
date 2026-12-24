'use client';

import useSWR from 'swr';
import { AuditTimeline, AuditTimelineSkeleton } from './AuditTimeline';
import { LoadError } from '@/components/ui/LoadError';
import { fetchRunAudit } from '@/lib/runAudit';
import type { HistoryRun } from './HistoryTable';

const RISK_TIER_BADGE: Record<1 | 2 | 3, string> = {
  1: 'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  2: 'text-[#92400e] dark:text-[#fbbf24] bg-[#92400e]/[0.08] dark:bg-[#fbbf24]/[0.08] ring-[#92400e]/20 dark:ring-[#fbbf24]/20',
  3: 'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
};
const RISK_TIER_LABEL: Record<1 | 2 | 3, string> = {
  1: 'Low risk', 2: 'Medium risk', 3: 'High risk',
};

const OUTCOME_BADGE: Record<string, string> = {
  approved:        'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  executed:        'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  rejected:        'text-zinc-600 dark:text-zinc-400 bg-zinc-100 dark:bg-zinc-800 ring-zinc-200 dark:ring-zinc-700',
  outcome_unknown: 'text-zinc-600 dark:text-zinc-400 bg-zinc-100 dark:bg-zinc-800 ring-zinc-200 dark:ring-zinc-700',
  expired:         'text-[#92400e] dark:text-[#fbbf24] bg-[#92400e]/[0.08] dark:bg-[#fbbf24]/[0.08] ring-[#92400e]/20 dark:ring-[#fbbf24]/20',
  blocked:         'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
  failed:          'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
};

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
}

export function HistoryDetailPanel({ run, isOpen, onClose }: Props) {
  // Keyed by run: selecting another run starts from no data, so nothing from
  // the previous run (timeline or payload) can carry over.
  const { data: events, error, isLoading, mutate } = useSWR(
    ['run-audit', run.correlation_id],
    ([, id]: [string, string]) => fetchRunAudit(id),
    { revalidateOnFocus: false },
  );
  const proposedPayload = events?.find(e => e.event_type === 'proposed')?.payload_redacted ?? null;

  const outcomeCls = OUTCOME_BADGE[run.current_state] ?? OUTCOME_BADGE['outcome_unknown']!;

  return (
    <>
      {/* Backdrop */}
      <div
        className={`fixed inset-0 bg-black/40 z-40 motion-safe:transition-opacity motion-safe:duration-200 ${isOpen ? 'opacity-100' : 'opacity-0'}`}
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Panel — slides in from right */}
      <div
        className={`fixed right-0 top-0 h-full w-full max-w-xl z-50 bg-white dark:bg-zinc-900 border-l border-zinc-200 dark:border-zinc-800 shadow-md dark:shadow-none overflow-y-auto motion-safe:transition-transform motion-safe:duration-[250ms] motion-safe:ease-out ${isOpen ? 'translate-x-0' : 'translate-x-full'}`}
        role="dialog"
        aria-modal="true"
        aria-label="Decision detail"
      >
        {/* Header */}
        <div className="flex items-start justify-between px-6 py-5 border-b border-zinc-200 dark:border-zinc-800">
          <div className="min-w-0 flex-1 pr-4">
            <div className="flex items-center gap-2 mb-1">
              <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset ${RISK_TIER_BADGE[run.risk_tier]}`}>
                {RISK_TIER_LABEL[run.risk_tier]}
              </span>
              <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ${outcomeCls}`}>
                {run.current_state.replace(/_/g, '\u00a0')}
              </span>
            </div>
            <h2 className="font-mono font-semibold text-base text-zinc-900 dark:text-zinc-50 truncate">
              {run.tool_name}
            </h2>
            <p className="mt-0.5 font-mono text-xs text-zinc-500 dark:text-zinc-400 truncate">
              {run.actor_id}
            </p>
          </div>

          <button
            onClick={onClose}
            className="shrink-0 flex items-center justify-center w-8 h-8 rounded-full text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 hover:text-zinc-700 dark:hover:text-zinc-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 motion-safe:transition-colors motion-safe:duration-150"
            aria-label="Close panel"
          >
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M1 1l12 12M13 1L1 13" />
            </svg>
          </button>
        </div>

        <div className="p-6 space-y-6">
          {/* Decision summary */}
          <div className="rounded-md border border-zinc-200 dark:border-zinc-800 divide-y divide-zinc-200 dark:divide-zinc-800 text-sm">
            <div className="flex items-center justify-between px-4 py-2.5">
              <span className="text-zinc-500 dark:text-zinc-400">Outcome</span>
              <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ${outcomeCls}`}>
                {run.current_state.replace(/_/g, '\u00a0')}
              </span>
            </div>
            <div className="flex items-center justify-between px-4 py-2.5">
              <span className="text-zinc-500 dark:text-zinc-400">
                {run.current_state === 'approved' ? 'Approved by' : 'Decided at'}
              </span>
              <span className="text-zinc-800 dark:text-zinc-200 font-mono text-xs truncate max-w-[200px]">
                {run.current_state === 'approved'
                  ? (run.approved_by ?? '—')
                  : <span title={run.updated_at}>{formatTs(run.updated_at)}</span>
                }
              </span>
            </div>
            {run.current_state === 'approved' && (
              <div className="flex items-center justify-between px-4 py-2.5">
                <span className="text-zinc-500 dark:text-zinc-400">Approved at</span>
                <span className="text-zinc-800 dark:text-zinc-200 text-xs tabular-nums" title={run.updated_at}>
                  {formatTs(run.updated_at)}
                </span>
              </div>
            )}
          </div>

          {/* Redacted payload */}
          <div>
            <div className="text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-2">
              Payload{' '}
              <span className="font-normal text-zinc-400 dark:text-zinc-500">(redacted — sensitive values HMAC-masked)</span>
            </div>
            {error ? (
              <p className="text-xs text-zinc-400 dark:text-zinc-500 italic">Unavailable — see the error below.</p>
            ) : isLoading || !events ? (
              <div className="animate-pulse h-20 rounded-md bg-zinc-100 dark:bg-zinc-800" aria-label="Loading payload" />
            ) : proposedPayload ? (
              <div>
                <pre className="text-xs font-mono text-zinc-800 dark:text-zinc-200 bg-zinc-50 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-md p-3 overflow-x-auto">
                  {JSON.stringify(proposedPayload, null, 2)}
                </pre>
                <button
                  onClick={() => void navigator.clipboard.writeText(JSON.stringify(proposedPayload, null, 2))}
                  className="mt-2 text-xs text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 underline focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 focus-visible:ring-offset-2 focus-visible:ring-offset-white dark:focus-visible:ring-offset-zinc-900 rounded motion-safe:transition-colors motion-safe:duration-150"
                >
                  Copy JSON
                </button>
              </div>
            ) : (
              <p className="text-xs text-zinc-400 dark:text-zinc-500 italic">No payload recorded.</p>
            )}
          </div>

          {/* Audit timeline */}
          <div>
            <div className="text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-3">
              Audit timeline
            </div>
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
      </div>
    </>
  );
}
