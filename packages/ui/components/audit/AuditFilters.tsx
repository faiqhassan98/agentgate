'use client';

import { useState } from 'react';
import { AuditTable } from './AuditTable';

const EVENT_TYPES = [
  'approval_hash_mismatch', 'approved', 'blocked', 'detail_viewed',
  'escalated', 'executed', 'executing', 'expired', 'failed',
  'idempotency_mismatch', 'idempotency_mismatch_capped',
  'identity_committed', 'identity_created', 'identity_disabled', 'identity_rotated',
  'outcome_unknown', 'proposed', 'rejected',
];

export function AuditFilters() {
  const [toolName, setToolName] = useState('');
  const [actorId, setActorId] = useState('');
  const [eventType, setEventType] = useState('');

  const filters = {
    tool_name: toolName || undefined,
    actor_id: actorId || undefined,
    event_type: eventType || undefined,
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-3">
        <input
          type="text"
          placeholder="Tool name"
          value={toolName}
          onChange={e => setToolName(e.target.value)}
          className="rounded border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 px-3 py-1.5 text-sm text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300"
        />
        <input
          type="text"
          placeholder="Actor ID"
          value={actorId}
          onChange={e => setActorId(e.target.value)}
          className="rounded border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 px-3 py-1.5 text-sm text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300"
        />
        <select
          value={eventType}
          onChange={e => setEventType(e.target.value)}
          className="rounded border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 px-3 py-1.5 text-sm text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300"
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
