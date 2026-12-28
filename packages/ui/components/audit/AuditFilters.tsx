'use client';

import { useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { AuditTable } from './AuditTable';
import { useDebouncedValue } from '@/lib/useDebouncedValue';
import { SafeText } from '@/components/ui/SafeText';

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

/** Run correlation ids are UUIDs (fixed length, no unbounded quantifiers). */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const fieldClass =
  'w-full rounded-md border border-field bg-surface px-3 py-1.5 text-sm text-fg placeholder:text-fg-subtle focus:outline-none focus-visible:ring-2 focus-visible:ring-focus sm:w-auto';

export function AuditFilters() {
  const [toolName, setToolName] = useState('');
  const [actorId, setActorId] = useState('');
  const [eventType, setEventType] = useState('');
  // The "Show N new events" button lives in the filter row (AuditTable renders
  // into this spot), and the hold area spans filters and table, so moving the
  // pointer from the table to the button doesn't let new rows in.
  const holdRef = useRef<HTMLDivElement>(null);
  const [slotHost, setSlotHost] = useState<HTMLDivElement | null>(null);

  // ?correlation_id= comes from History's "View in audit log". It shows as a
  // removable chip; removing it updates the URL.
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const correlationId = params.get('correlation_id');
  const correlationValid = correlationId === null || UUID_RE.test(correlationId);

  function clearCorrelation() {
    const next = new URLSearchParams(params.toString());
    next.delete('correlation_id');
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  // Inputs update immediately; the query waits until typing pauses.
  // The event type select is a single choice, so it applies at once.
  const debouncedToolName = useDebouncedValue(toolName.trim(), TEXT_FILTER_DEBOUNCE_MS);
  const debouncedActorId = useDebouncedValue(actorId.trim(), TEXT_FILTER_DEBOUNCE_MS);

  const filters = {
    tool_name: debouncedToolName || undefined,
    actor_id: debouncedActorId || undefined,
    event_type: eventType || undefined,
    correlation_id: correlationId && correlationValid ? correlationId : undefined,
  };

  return (
    <div ref={holdRef} data-hold-root className="space-y-4">
      {/* Below sm the slot wraps under the full-width fields; the negative margin
          trims the space under it so the gap above the table stays small. */}
      <div className="flex flex-wrap items-center gap-3 max-sm:-mb-3">
        <input
          type="text"
          placeholder="Tool name"
          aria-label="Filter by tool name"
          value={toolName}
          onChange={e => setToolName(e.target.value)}
          className={fieldClass}
        />
        <input
          type="text"
          placeholder="Actor ID"
          aria-label="Filter by actor ID"
          value={actorId}
          onChange={e => setActorId(e.target.value)}
          className={fieldClass}
        />
        <select
          aria-label="Filter by event type"
          value={eventType}
          onChange={e => setEventType(e.target.value)}
          className={fieldClass}
        >
          <option value="">All event types</option>
          {EVENT_TYPES.map(et => (
            <option key={et} value={et}>{et}</option>
          ))}
        </select>
        {/* "Show N new events": fixed size and always present, so nothing moves when
            the button appears. Flush right after the select; a run chip wraps below
            it. On phones it comes last, just above the table. */}
        <div ref={setSlotHost} data-new-rows-slot className="ml-auto flex h-8 w-56 max-w-full shrink-0 items-center justify-end max-sm:order-last" />
        {correlationId !== null && (
          <span
            data-correlation-chip={correlationValid ? 'valid' : 'invalid'}
            className={
              'inline-flex max-w-full items-center gap-2 rounded-full border py-1 pl-3 pr-1 text-xs '
              + (correlationValid ? 'border-brand-violet bg-brand-violet/10 text-fg' : 'border-warning/60 bg-warning/10 text-fg')
            }
          >
            <span className="min-w-0 break-all">
              {correlationValid ? 'Run ' : 'Not a valid run ID: '}
              <code className="font-mono"><SafeText text={correlationId} /></code>
            </span>
            <button
              type="button"
              onClick={clearCorrelation}
              aria-label="Remove run filter"
              className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-fg-muted hover:bg-surface-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
            >
              <svg width="10" height="10" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                <path d="M1 1l12 12M13 1L1 13" />
              </svg>
            </button>
          </span>
        )}
      </div>
      {correlationValid ? (
        <AuditTable filters={filters} slotPlacement={{ host: slotHost, holdRef }} />
      ) : (
        <p role="status" data-invalid-run-filter className="rounded-lg border border-warning/40 bg-warning/10 px-4 py-3 text-sm text-fg">
          The run ID in the address isn’t a valid run ID, so nothing was looked up. Remove the filter to see the full log.
        </p>
      )}
    </div>
  );
}
