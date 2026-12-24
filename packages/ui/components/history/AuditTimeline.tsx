'use client';

import type { RunAuditEvent } from '@/lib/runAudit';
import { Skeleton } from '@/components/ui/Skeleton';

interface Props {
  events: RunAuditEvent[];
}

// Dot colours are decoration only; the event type is always written out.
const EVENT_COLOR: Record<string, string> = {
  proposed:        'bg-brand-violet',
  escalated:       'bg-brand-magenta',
  approved:        'bg-success',
  executed:        'bg-success',
  rejected:        'bg-fg-subtle',
  blocked:         'bg-danger',
  failed:          'bg-danger',
  expired:         'bg-warning',
  outcome_unknown: 'bg-warning',
};

function formatTs(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

export function AuditTimelineSkeleton() {
  return (
    <div className="space-y-3">
      {[...Array(3)].map((_, i) => (
        <div key={i} className="flex items-start gap-3">
          <Skeleton className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full" />
          <div className="flex-1 space-y-1">
            <Skeleton className="h-3.5 w-24" />
            <Skeleton className="h-3 w-32" />
          </div>
        </div>
      ))}
    </div>
  );
}

/** Presentational only: the caller loads the run's events (see fetchRunAudit). */
export function AuditTimeline({ events }: Props) {
  if (events.length === 0) {
    return (
      <p className="text-xs italic text-fg-muted">No audit events found.</p>
    );
  }

  return (
    <ol className="relative space-y-0">
      {events.map((ev, idx) => {
        const dotColor = EVENT_COLOR[ev.event_type] ?? 'bg-fg-subtle';
        const isLast = idx === events.length - 1;
        return (
          <li key={ev.seq_no} className="flex items-start gap-3 pb-3 relative">
            {/* Vertical connector line */}
            {!isLast && (
              <div aria-hidden="true" className="absolute bottom-0 left-[4px] top-3.5 w-px bg-line-strong" />
            )}
            <div aria-hidden="true" className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${dotColor}`} />
            <div className="flex-1 min-w-0">
              <div className="flex items-baseline justify-between gap-2 flex-wrap">
                <span className="font-mono text-xs font-medium text-fg">
                  {ev.event_type}
                </span>
                <span
                  className="whitespace-nowrap text-xs tabular-nums text-fg-subtle"
                  title={ev.created_at}
                >
                  {formatTs(ev.created_at)}
                </span>
              </div>
              {ev.actor_id && (
                <p className="mt-0.5 truncate text-xs text-fg-muted">
                  {ev.actor_id}
                </p>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
