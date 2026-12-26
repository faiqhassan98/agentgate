import { fetchJson } from './fetchJson';

export interface RunAuditEvent {
  seq_no: number;
  event_type: string;
  actor_id: string;
  tool_name: string;
  payload_redacted: Record<string, unknown> | null;
  /** Gateway-written metadata, e.g. { from, to, reason, policy } on state changes. */
  metadata?: unknown;
  created_at: string;
  /** Chain link (HMAC output) for this event; a receipt names its decision event's hash. */
  event_hash?: string;
}

interface AuditPage {
  events: RunAuditEvent[];
  next_cursor: string | null;
}

const PAGE_LIMIT = 200;
/** A run has a handful of events; hitting this means something is wrong, so fail loudly. */
export const MAX_PAGES = 25;

/** Loads every audit event for one run, following next_cursor. Throws on any failed page. */
export async function fetchRunAudit(correlationId: string): Promise<RunAuditEvent[]> {
  const events: RunAuditEvent[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const params = new URLSearchParams({ correlation_id: correlationId, limit: String(PAGE_LIMIT) });
    if (cursor) params.set('cursor', cursor);
    const body: AuditPage = await fetchJson<AuditPage>(`/api/audit?${params.toString()}`);
    events.push(...body.events);
    cursor = body.next_cursor;
    if (cursor === null) return events;
  }
  throw new Error(`Audit trail is longer than ${MAX_PAGES * PAGE_LIMIT} events; not shown partially`);
}
