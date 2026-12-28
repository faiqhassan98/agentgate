'use client';

import type { ReactNode } from 'react';
import type { RunAuditEvent } from '@/lib/runAudit';
import { formatDateTime } from '@/lib/datetime';
import { auditSeverity, type AuditSeverity } from '@/lib/auditSeverity';
import { readReason, readRejectionNote, readVerdicts, reasonText } from '@/lib/escalation';
import { PolicyVerdicts } from '@/components/ui/PolicyVerdicts';
import { Shimmer } from '@/components/ui/Shimmer';
import { SafeText } from '@/components/ui/SafeText';

interface Props {
  events: RunAuditEvent[];
}

// Dot colours come from auditSeverity and are decoration only: every step's
// event is written out in words.
const DOT: Record<AuditSeverity, string> = {
  success: 'bg-success',
  danger: 'bg-danger',
  warning: 'bg-warning',
  neutral: 'bg-fg-subtle',
};

const LABEL: Record<string, string> = {
  proposed: 'Proposed',
  escalated: 'Escalated',
  blocked: 'Blocked',
  approved: 'Approved',
  rejected: 'Rejected',
  expired: 'Expired',
  executing: 'Execution started',
  executed: 'Executed',
  failed: 'Failed',
  outcome_unknown: 'Outcome unknown',
  quorum_vote: 'Vote recorded',
  detail_viewed: 'Viewed',
  approval_hash_mismatch: 'Approval attempt with a different payload',
  idempotency_mismatch: 'Retry with a different payload refused',
  idempotency_mismatch_capped: 'Mismatched retries capped',
  receipt_write_failed: 'Receipt couldn’t be written',
  evidence_exported: 'Evidence exported',
};

export type TimelineItem =
  | { kind: 'event'; event: RunAuditEvent }
  | { kind: 'views'; events: RunAuditEvent[] };

/** Events in order; two or more detail_viewed in a row become one "Viewed N times" item. */
export function buildTimeline(events: RunAuditEvent[]): TimelineItem[] {
  const items: TimelineItem[] = [];
  let run: RunAuditEvent[] = [];
  const flush = () => {
    if (run.length === 1) items.push({ kind: 'event', event: run[0]! });
    else if (run.length > 1) items.push({ kind: 'views', events: run });
    run = [];
  };
  for (const ev of events) {
    if (ev.event_type === 'detail_viewed') { run.push(ev); continue; }
    flush();
    items.push({ kind: 'event', event: ev });
  }
  flush();
  return items;
}

function fromState(ev: RunAuditEvent): unknown {
  return (ev.metadata as { from?: unknown } | null)?.from;
}

export interface StepActor {
  label: string;
  /** True when the gateway made the decision; the stored actor_id is the run's agent. */
  system: boolean;
}

/**
 * Who the timeline credits with a step. applyEvent stores the run's agent as
 * actor_id for every event except approve/reject, so for steps the gateway
 * decides the agent's ID would be misleading. Display only: stored data and the
 * Audit log keep the real actor_id.
 * - escalated / blocked, and executing straight from proposed: written from the
 *   policy engine's verdict (policy/engine.ts → policy_escalate/block/allow).
 * - expired: the gateway's TTL check (sweeper, or the approval path on a late call).
 * - failed from pending_approval: the gateway's catalog check (CATALOG_CHANGED).
 */
export function stepActor(ev: RunAuditEvent): StepActor {
  switch (ev.event_type) {
    case 'escalated':
    case 'blocked':
      return { label: 'Policy engine', system: true };
    case 'executing':
      if (fromState(ev) === 'proposed') return { label: 'Policy engine', system: true };
      break;
    case 'expired':
      return { label: 'Gateway', system: true };
    case 'failed':
      if (fromState(ev) === 'pending_approval') return { label: 'Gateway', system: true };
      break;
  }
  return { label: ev.actor_id, system: false };
}

/**
 * The step's heading, naming who did it where that is the point of the step.
 * A plain string that can hold an actor ID: render it with SafeText.
 */
export function stepTitle(ev: RunAuditEvent): string {
  const reason = readReason(ev.metadata);
  switch (ev.event_type) {
    case 'approved': return `Approved by ${ev.actor_id}`;
    case 'rejected':
      if (reason === 'PAYLOAD_HASH_MISMATCH') return 'Approval refused: the payload didn’t match';
      if (reason === 'REJECTED_BY_APPROVER') return `Rejected by ${ev.actor_id}`;
      return 'Rejected';
    case 'quorum_vote': return `Vote by ${ev.actor_id}`;
    case 'detail_viewed': return `Viewed by ${ev.actor_id}`;
    case 'evidence_exported': return `Evidence exported by ${ev.actor_id}`;
    case 'executing':
      return fromState(ev) === 'proposed' ? 'Allowed by policy, execution started' : 'Execution started';
    default: return LABEL[ev.event_type] ?? ev.event_type;
  }
}

function Step({ severity, title, time, actor, children, last }: {
  severity: AuditSeverity; title: string; time: string; actor: StepActor | null; children?: ReactNode; last: boolean;
}) {
  return (
    <li data-step data-severity={severity} className="relative flex items-start gap-3 pb-4">
      {!last && <div aria-hidden="true" className="absolute bottom-0 left-[4px] top-3.5 w-px bg-line-strong" />}
      <div aria-hidden="true" data-dot className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${DOT[severity]}`} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline justify-between gap-x-2">
          <span data-step-title className="text-sm font-medium text-fg"><SafeText text={title} /></span>
          <time dateTime={time} className="whitespace-nowrap text-xs tabular-nums text-fg-subtle">{formatDateTime(time)}</time>
        </div>
        {actor && (
          <p data-step-actor={actor.system ? 'system' : 'identity'} className={`mt-0.5 truncate text-xs text-fg-muted ${actor.system ? '' : 'font-mono'}`}>
            <SafeText text={actor.label} />
          </p>
        )}
        {children && <div className="mt-2 space-y-2">{children}</div>}
      </div>
    </li>
  );
}

function EventStep({ ev, last }: { ev: RunAuditEvent; last: boolean }) {
  const title = stepTitle(ev);
  const actor = stepActor(ev);
  // "Approved by approver-002" already names them: no second line repeating the ID.
  const titleNamesActor = !actor.system && title.endsWith(` by ${actor.label}`);
  const reason = readReason(ev.metadata);
  const verdicts = readVerdicts(ev.metadata);
  const note = ev.event_type === 'rejected' ? readRejectionNote(ev.metadata) : null;
  const mismatch = ev.event_type === 'rejected' && reason === 'PAYLOAD_HASH_MISMATCH';
  const strikes = (ev.metadata as { strikes?: unknown } | null)?.strikes;
  // Every recorded reason code stays visible, after its plain sentence when there is one.
  const sentence: ReactNode = reason === null ? null
    : mismatch ? (
      // ApprovalService rejects on the third approval attempt whose payload hash didn't match.
      <>
        The approval by <span className="font-mono"><SafeText text={ev.actor_id} /></span> was refused because the payload didn’t match what
        was approved{typeof strikes === 'number' ? ` (attempt ${strikes} with a different payload)` : ''}. Nothing ran.
      </>
    )
    : reasonText(reason, ev.event_type);

  return (
    <Step severity={auditSeverity(ev.event_type)} title={title} time={ev.created_at} actor={titleNamesActor ? null : actor} last={last}>
      {reason !== null && (
        <p data-step-reason className="text-xs text-fg">
          {sentence && <>{sentence} </>}
          <code className={sentence ? 'font-mono text-[11px] text-fg-muted' : 'font-mono'}><SafeText text={reason} /></code>
        </p>
      )}
      {note && (
        <blockquote data-rejection-note className="rounded-md border-l-2 border-danger/50 bg-surface-2 px-3 py-2 text-xs text-fg">
          <span className="font-medium">Rejection note: </span><SafeText text={note} multiline />
        </blockquote>
      )}
      <PolicyVerdicts verdicts={verdicts} />
    </Step>
  );
}

function ViewsStep({ events, last }: { events: RunAuditEvent[]; last: boolean }) {
  return (
    <Step severity="neutral" title={`Viewed ${events.length} times`} time={events[0]!.created_at} actor={null} last={last}>
      <details data-views-group className="rounded-md border border-line">
        <summary className="cursor-pointer rounded-md px-3 py-1.5 text-xs text-fg-muted hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
          Who viewed it and when
        </summary>
        <ul className="divide-y divide-line border-t border-line">
          {events.map(ev => (
            <li key={ev.seq_no} className="flex flex-wrap justify-between gap-2 px-3 py-1.5 text-xs">
              <span className="font-mono text-fg"><SafeText text={ev.actor_id} /></span>
              <time dateTime={ev.created_at} className="tabular-nums text-fg-subtle">{formatDateTime(ev.created_at)}</time>
            </li>
          ))}
        </ul>
      </details>
    </Step>
  );
}

export function AuditTimelineSkeleton() {
  return (
    <div className="space-y-4" aria-hidden="true">
      {[...Array(4)].map((_, i) => (
        <div key={i} className="flex items-start gap-3">
          <Shimmer className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full" />
          <div className="flex-1 space-y-1.5">
            <Shimmer className="h-3.5 w-40" />
            <Shimmer className="h-3 w-24" />
          </div>
        </div>
      ))}
    </div>
  );
}

/** Presentational only: the caller loads the run's events (see fetchRunAudit). */
export function AuditTimeline({ events }: Props) {
  if (events.length === 0) {
    return <p className="text-xs italic text-fg-muted">No audit events found.</p>;
  }
  const items = buildTimeline(events);
  return (
    <ol data-timeline className="relative">
      {items.map((item, i) => {
        const last = i === items.length - 1;
        return item.kind === 'views'
          ? <ViewsStep key={`v-${item.events[0]!.seq_no}`} events={item.events} last={last} />
          : <EventStep key={item.event.seq_no} ev={item.event} last={last} />;
      })}
    </ol>
  );
}
