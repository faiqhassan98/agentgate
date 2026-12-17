'use client';

import useSWR from 'swr';
import { useState } from 'react';
import { auditSeverity } from '@/lib/auditSeverity';

interface AuditEvent {
  seq_no: number;
  action_run_id: string;
  event_type: string;
  actor_id: string;
  tool_name: string;
  payload_redacted: unknown;
  metadata: unknown;
  created_at: string;
}

interface AuditResponse {
  events: AuditEvent[];
  next_cursor: string | null;
}

interface Filters {
  tool_name?: string;
  actor_id?: string;
  event_type?: string;
}

function buildUrl(filters: Filters, cursor?: string): string {
  const params = new URLSearchParams();
  if (filters.tool_name) params.set('tool_name', filters.tool_name);
  if (filters.actor_id) params.set('actor_id', filters.actor_id);
  if (filters.event_type) params.set('event_type', filters.event_type);
  if (cursor) params.set('cursor', cursor);
  const qs = params.toString();
  return `/api/audit${qs ? `?${qs}` : ''}`;
}

const SEVERITY_CLASSES: Record<string, string> = {
  critical: 'text-[#991b1b] dark:text-[#f87171] font-semibold',
  warning:  'text-[#92400e] dark:text-[#fbbf24]',
  info:     'text-[#1e40af] dark:text-[#60a5fa]',
  neutral:  'text-zinc-600 dark:text-zinc-400',
};

const fetcher = (url: string) => fetch(url).then(r => r.json()) as Promise<AuditResponse>;

export function AuditTable({ filters }: { filters: Filters }) {
  const [cursors, setCursors] = useState<string[]>([]);
  const [allEvents, setAllEvents] = useState<AuditEvent[]>([]);

  const lastCursor = cursors[cursors.length - 1];
  const url = buildUrl(filters, lastCursor);

  const { data: latestPage, isLoading } = useSWR<AuditResponse>(url, fetcher, {
    refreshInterval: 30000,
    onSuccess: (data) => {
      if (!lastCursor) {
        setAllEvents(data.events);
      } else {
        setAllEvents(prev => {
          const existing = new Set(prev.map(e => e.seq_no));
          const newEvents = data.events.filter(e => !existing.has(e.seq_no));
          return [...prev, ...newEvents];
        });
      }
    },
  });

  const nextCursor = latestPage?.next_cursor ?? null;

  if (isLoading && allEvents.length === 0) {
    return <div className="text-sm text-zinc-500 dark:text-zinc-400 py-4">Loading…</div>;
  }

  if (!isLoading && allEvents.length === 0) {
    return <div className="text-sm text-zinc-500 dark:text-zinc-400 py-4">No audit events.</div>;
  }

  return (
    <div>
      <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-zinc-50 dark:bg-zinc-900 border-b border-zinc-200 dark:border-zinc-800">
            <tr>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400 font-mono">seq</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Event type</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Tool</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Actor</th>
              <th className="px-4 py-3 text-left font-medium text-zinc-600 dark:text-zinc-400">Time</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
            {allEvents.map(ev => {
              const sev = auditSeverity(ev.event_type);
              return (
                <tr key={ev.seq_no} className="hover:bg-zinc-50 dark:hover:bg-zinc-800/50">
                  <td className="px-4 py-3 font-mono text-xs text-zinc-500 dark:text-zinc-400">{ev.seq_no}</td>
                  <td className={`px-4 py-3 font-mono text-xs ${SEVERITY_CLASSES[sev]}`}>
                    {ev.event_type}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-zinc-700 dark:text-zinc-300">{ev.tool_name}</td>
                  <td className="px-4 py-3 font-mono text-xs text-zinc-600 dark:text-zinc-400">{ev.actor_id}</td>
                  <td className="px-4 py-3 text-xs text-zinc-500 dark:text-zinc-400">
                    {new Date(ev.created_at).toLocaleString()}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {nextCursor && (
        <div className="mt-4 flex justify-center">
          <button
            onClick={() => setCursors(prev => [...prev, nextCursor])}
            className="rounded-md border border-zinc-300 dark:border-zinc-700 px-4 py-2 text-sm text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 motion-safe:transition-colors motion-safe:duration-150"
          >
            Load more
          </button>
        </div>
      )}
    </div>
  );
}
