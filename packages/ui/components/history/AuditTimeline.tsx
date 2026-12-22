'use client';

import { useEffect } from 'react';
import useSWR from 'swr';

interface AuditEvent {
  seq_no: number;
  event_type: string;
  actor_id: string;
  tool_name: string;
  payload_redacted: Record<string, unknown> | null;
  created_at: string;
}

interface AuditResponse {
  events: AuditEvent[];
}

interface Props {
  correlationId: string;
  // The proposed event's payload_redacted is exposed here so callers can render it.
  onProposedPayload?: (payload: Record<string, unknown>) => void;
}

const fetcher = (url: string) => fetch(url).then(r => r.json() as Promise<AuditResponse>);

// Bullet colors match design-system outcome palette.
const EVENT_COLOR: Record<string, string> = {
  proposed:        'bg-brand-400',
  pending_approval:'bg-brand-300',
  approved:        'bg-[#166534] dark:bg-[#4ade80]',
  executed:        'bg-[#166534] dark:bg-[#4ade80]',
  rejected:        'bg-zinc-400 dark:bg-zinc-600',
  blocked:         'bg-[#991b1b] dark:bg-[#f87171]',
  failed:          'bg-[#991b1b] dark:bg-[#f87171]',
  expired:         'bg-[#92400e] dark:bg-[#fbbf24]',
  outcome_unknown: 'bg-zinc-400 dark:bg-zinc-600',
};

function formatTs(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

export function AuditTimeline({ correlationId, onProposedPayload }: Props) {
  const { data, isLoading } = useSWR<AuditResponse>(
    `/api/audit?correlation_id=${encodeURIComponent(correlationId)}&limit=50`,
    fetcher,
    { revalidateOnFocus: false },
  );

  const events = data?.events ?? [];

  // Fire callback once when proposed event's payload is available.
  useEffect(() => {
    if (!onProposedPayload || !data) return;
    const proposed = data.events.find(e => e.event_type === 'proposed');
    if (proposed?.payload_redacted) {
      onProposedPayload(proposed.payload_redacted);
    }
  }, [data, onProposedPayload]);

  if (isLoading) {
    return (
      <div className="space-y-3">
        {[...Array(3)].map((_, i) => (
          <div key={i} className="flex items-start gap-3">
            <div className="mt-1 w-2.5 h-2.5 rounded-full animate-pulse bg-zinc-200 dark:bg-zinc-700 shrink-0" />
            <div className="flex-1 space-y-1">
              <div className="animate-pulse h-3.5 w-24 rounded bg-zinc-100 dark:bg-zinc-800" />
              <div className="animate-pulse h-3 w-32 rounded bg-zinc-100 dark:bg-zinc-800" />
            </div>
          </div>
        ))}
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <p className="text-xs text-zinc-500 dark:text-zinc-500 italic">No audit events found.</p>
    );
  }

  return (
    <ol className="relative space-y-0">
      {events.map((ev, idx) => {
        const dotColor = EVENT_COLOR[ev.event_type] ?? 'bg-zinc-400 dark:bg-zinc-600';
        const isLast = idx === events.length - 1;
        return (
          <li key={ev.seq_no} className="flex items-start gap-3 pb-3 relative">
            {/* Vertical connector line */}
            {!isLast && (
              <div className="absolute left-[4px] top-3.5 bottom-0 w-px bg-zinc-200 dark:bg-zinc-700" />
            )}
            <div className={`mt-1 w-2.5 h-2.5 rounded-full shrink-0 ${dotColor}`} />
            <div className="flex-1 min-w-0">
              <div className="flex items-baseline justify-between gap-2 flex-wrap">
                <span className="text-xs font-medium font-mono text-zinc-800 dark:text-zinc-200">
                  {ev.event_type}
                </span>
                <span
                  className="text-xs tabular-nums text-zinc-400 dark:text-zinc-500 whitespace-nowrap"
                  title={ev.created_at}
                >
                  {formatTs(ev.created_at)}
                </span>
              </div>
              {ev.actor_id && (
                <p className="mt-0.5 text-xs text-zinc-500 dark:text-zinc-500 truncate">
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
