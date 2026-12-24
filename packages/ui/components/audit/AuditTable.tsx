'use client';

import useSWRInfinite from 'swr/infinite';
import { auditSeverity, type AuditSeverity } from '@/lib/auditSeverity';
import { fetchJson } from '@/lib/fetchJson';
import { LoadError } from '@/components/ui/LoadError';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { Table, TBody, TD, TH, THead } from '@/components/ui/Table';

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

const SEVERITY_CLASSES: Record<AuditSeverity, string> = {
  danger:  'text-danger font-semibold',
  warning: 'text-warning font-semibold',
  success: 'text-success',
  neutral: 'text-fg-muted',
};

function AuditHead() {
  return (
    <THead>
      <tr>
        <TH className="font-mono">Seq</TH>
        <TH>Event type</TH>
        <TH>Tool</TH>
        <TH>Actor</TH>
        <TH>Time</TH>
      </tr>
    </THead>
  );
}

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
    return (
      <Table aria-busy="true" aria-label="Loading audit log">
        <AuditHead />
        <TBody>
          {[...Array(6)].map((_, i) => (
            <tr key={i}>
              {[...Array(5)].map((_, j) => (
                <td key={j} className="px-4 py-3"><Skeleton className={`h-3.5 ${j === 0 ? 'w-8' : j === 1 ? 'w-32' : 'w-24'}`} /></td>
              ))}
            </tr>
          ))}
        </TBody>
      </Table>
    );
  }

  if (allEvents.length === 0) {
    return (
      <Card>
        <EmptyState title="No audit events." description="Nothing matches these filters yet." />
      </Card>
    );
  }

  return (
    <div>
      {error && (
        <LoadError compact title="Couldn't refresh the audit log" error={error} onRetry={() => void mutate()} />
      )}
      <Table>
        <AuditHead />
        <TBody>
          {allEvents.map(ev => {
            const sev = auditSeverity(ev.event_type);
            return (
              <tr key={ev.seq_no} className="hover:bg-surface-2">
                <TD className="font-mono text-xs text-fg-subtle">{ev.seq_no}</TD>
                <TD className={`font-mono text-xs ${SEVERITY_CLASSES[sev]}`}>{ev.event_type}</TD>
                <TD className="font-mono text-xs text-fg">{ev.tool_name}</TD>
                <TD className="font-mono text-xs text-fg-muted">{ev.actor_id}</TD>
                <TD className="text-xs text-fg-muted">{new Date(ev.created_at).toLocaleString()}</TD>
              </tr>
            );
          })}
        </TBody>
      </Table>
      {nextCursor && !error && (
        <div className="mt-4 flex justify-center">
          <Button onClick={() => void setSize(size + 1)} disabled={isLoadingMore}>
            {isLoadingMore ? 'Loading…' : 'Load more'}
          </Button>
        </div>
      )}
    </div>
  );
}
