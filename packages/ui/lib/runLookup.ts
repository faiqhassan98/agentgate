import { assertOk } from './fetchJson';
import type { RunAuditEvent } from './runAudit';

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type LookupResult =
  | { kind: 'not_found' }
  | {
    kind: 'found';
    correlationId: string;
    toolName: string;
    /** The run's state from its latest state-changing event; 'proposed' if it has none yet. */
    state: string;
    /** When that state was reached. */
    at: string;
  };

const PAGE_LIMIT = 200;
const MAX_PAGES = 3;

/** State-changing events carry metadata.to (written by applyEvent); detail_viewed, evidence_exported etc. don't. */
function stateOf(ev: RunAuditEvent): string | null {
  const to = (ev.metadata as { to?: unknown } | null | undefined)?.to;
  return typeof to === 'string' ? to : null;
}

/**
 * Finds a run by its ID (correlation_id) through GET /audit, newest first.
 * Read-only: /audit writes nothing (unlike the approval detail route). The
 * status shown is the latest state-changing event, never a view or export.
 */
export async function lookupRun(correlationId: string, signal?: AbortSignal): Promise<LookupResult> {
  let cursor: string | null = null;
  let proposed: RunAuditEvent | null = null;
  let any: RunAuditEvent | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const params = new URLSearchParams({ correlation_id: correlationId, order: 'desc', limit: String(PAGE_LIMIT) });
    if (cursor) params.set('cursor', cursor);
    const res = await assertOk(await fetch(`/api/audit?${params.toString()}`, { signal }));
    const body = await res.json() as { events: RunAuditEvent[]; next_cursor: string | null };
    for (const ev of body.events) {
      any ??= ev;
      const state = stateOf(ev);
      if (state) return { kind: 'found', correlationId, toolName: ev.tool_name, state, at: ev.created_at };
      if (ev.event_type === 'proposed') proposed = ev;
    }
    cursor = body.next_cursor;
    if (!cursor) break;
  }
  if (proposed) return { kind: 'found', correlationId, toolName: proposed.tool_name, state: 'proposed', at: proposed.created_at };
  if (any) return { kind: 'found', correlationId, toolName: any.tool_name, state: 'unknown', at: any.created_at };
  return { kind: 'not_found' };
}
