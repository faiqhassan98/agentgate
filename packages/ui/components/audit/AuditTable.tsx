'use client';

import useSWRInfinite from 'swr/infinite';
import { auditSeverity } from '@/lib/auditSeverity';
import { fetchJson } from '@/lib/fetchJson';
import { LoadError } from '@/components/ui/LoadError';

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
  // Newest first. A refresh re-requests page 1, which is where new events land;
  // later pages are keyed by the cursor of the page before, so if page 1 moves
  // they are re-fetched from the new cursor (no gaps, no duplicates).
  params.set('order', 'desc');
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

export function AuditTable({ filters }: { filters: Filters }) {
  // Page keys are built from the filters, so a filter change gives a new first
  // key and useSWRInfinite starts again at page 1; no cursor state to reset.
  const getKey = (index: number, prev: AuditResponse | null): string | null => {
    if (index === 0) return buildUrl(filters);
    if (!prev?.next_cursor) return null;
    return buildUrl(filters, prev.next_cursor);
  };

  const { data: pages, error, isLoading, size, setSize, mutate } = useSWRInfinite<AuditResponse>(
    getKey,
    fetchJson<AuditResponse>,
    { refreshInterval: 30000 },
  );

  const allEvents = pages?.flatMap(p => p.events) ?? [];
  const nextCursor = pages?.[pages.length - 1]?.next_cursor ?? null;
  const isLoadingMore = !error && size > 0 && pages !== undefined && pages[size - 1] === undefined;

  if (error && allEvents.length === 0) {
    return <LoadError title="Couldn't load the audit log" error={error} onRetry={() => void mutate()} />;
  }

  if (isLoading || pages === undefined) {
    return <div className="text-sm text-zinc-500 dark:text-zinc-400 py-4">Loading…</div>;
  }

  if (allEvents.length === 0) {
    return <div className="text-sm text-zinc-500 dark:text-zinc-400 py-4">No audit events.</div>;
  }

  return (
    <div>
      {error && (
        <LoadError compact title="Couldn't refresh the audit log" error={error} onRetry={() => void mutate()} />
      )}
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
      {nextCursor && !error && (
        <div className="mt-4 flex justify-center">
          <button
            onClick={() => void setSize(size + 1)}
            disabled={isLoadingMore}
            className="rounded-md border border-zinc-300 dark:border-zinc-700 px-4 py-2 text-sm text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 motion-safe:transition-colors motion-safe:duration-150"
          >
            {isLoadingMore ? 'Loading…' : 'Load more'}
          </button>
        </div>
      )}
    </div>
  );
}
