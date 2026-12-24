'use client';

import { useState } from 'react';
import { AuditTable } from './AuditTable';
import { useDebouncedValue } from '@/lib/useDebouncedValue';

// Mirrors AUDIT_EVENT_TYPES in packages/gateway/src/audit/chain.ts.
export const EVENT_TYPES = [
  'approval_hash_mismatch', 'approved', 'blocked', 'detail_viewed',
  'escalated', 'evidence_exported', 'executed', 'executing', 'expired', 'failed',
  'idempotency_mismatch', 'idempotency_mismatch_capped',
  'identity_committed', 'identity_created', 'identity_disabled', 'identity_rotated',
  'outcome_unknown', 'proposed', 'quorum_vote', 'receipt_write_failed', 'rejected',
];

/** Text filters wait this long after the last keystroke before querying. */
export const TEXT_FILTER_DEBOUNCE_MS = 300;

export function AuditFilters() {
  const [toolName, setToolName] = useState('');
  const [actorId, setActorId] = useState('');
  const [eventType, setEventType] = useState('');

  // Inputs update immediately; the query waits until typing pauses.
  // The event type select is a single choice, so it applies at once.
  const debouncedToolName = useDebouncedValue(toolName.trim(), TEXT_FILTER_DEBOUNCE_MS);
  const debouncedActorId = useDebouncedValue(actorId.trim(), TEXT_FILTER_DEBOUNCE_MS);

  const filters = {
    tool_name: debouncedToolName || undefined,
    actor_id: debouncedActorId || undefined,
    event_type: eventType || undefined,
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-3">
        <input
          type="text"
          placeholder="Tool name"
          aria-label="Filter by tool name"
          value={toolName}
          onChange={e => setToolName(e.target.value)}
          className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm text-fg placeholder:text-fg-subtle focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
        />
        <input
          type="text"
          placeholder="Actor ID"
          aria-label="Filter by actor ID"
          value={actorId}
          onChange={e => setActorId(e.target.value)}
          className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm text-fg placeholder:text-fg-subtle focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
        />
        <select
          aria-label="Filter by event type"
          value={eventType}
          onChange={e => setEventType(e.target.value)}
          className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm text-fg placeholder:text-fg-subtle focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
        >
          <option value="">All event types</option>
          {EVENT_TYPES.map(et => (
            <option key={et} value={et}>{et}</option>
          ))}
        </select>
      </div>
      <AuditTable filters={filters} />
    </div>
  );
}
