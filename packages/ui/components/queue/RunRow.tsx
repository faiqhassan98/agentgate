'use client';

import { useMemo } from 'react';
import { useTTL } from '@/lib/useTTL';
import { cn } from '@/lib/cn';
import { SafeText } from '@/components/ui/SafeText';
import { safeString } from '@/lib/unsafeText';
import { Badge } from '@/components/ui/Badge';
import { TD, TR } from '@/components/ui/Table';
import { TTLRing } from './TTLRing';
import { ACTION_CLASS_TONE, RISK_SHORT, RISK_TONE, rowOpenButton, type ActionClass } from '@/lib/runDisplay';

export interface QueueRun {
  id: string;
  correlation_id: string;
  tool_name: string;
  actor_id: string;
  current_state: string;
  risk_tier: 1 | 2 | 3;
  ttl_expires_at: string | null;
  created_at: string;
  quorum_threshold?: number;
  votes_so_far?: number;
  /** owner/repo etc. from the gateway; null when it can't be shown in plain text. */
  target?: string | null;
  /**
   * false: the gateway can't prove this run from its audit log (or its row says
   * something else). It refuses to decide it; the row says so.
   */
  verified?: boolean;
}

interface Props {
  run: QueueRun;
  /** From the tool catalog by tool name; null if the tool isn't in it. */
  actionClass?: ActionClass | null;
  serverDate: string | null;
  fetchStart: number;
  clientReceiveTime: number;
  isSelected: boolean;
  onClick: () => void;
  /**
   * The run has left the queue (decided or expired) but its row is held in
   * place while the pointer or focus is on the table. Shown as such, never as
   * pending; it still opens, and the panel says what happened.
   */
  departed?: boolean;
}

// Left accent stripe; the risk is also written out in its own column.
// The max-md: copies keep the stripe on stacked cards, whose border is set per breakpoint.
const RISK_TIER_BORDER: Record<1 | 2 | 3, string> = {
  1: 'border-l-success max-md:border-l-success',
  2: 'border-l-warning max-md:border-l-warning',
  3: 'border-l-danger max-md:border-l-danger',
};

export function ttlWindowMs(run: { ttl_expires_at: string | null; created_at?: string }): number | null {
  if (!run.ttl_expires_at || !run.created_at) return null;
  const total = new Date(run.ttl_expires_at).getTime() - new Date(run.created_at).getTime();
  return Number.isFinite(total) && total > 0 ? total : null;
}

export function RunRow({ run, actionClass = null, serverDate, fetchStart, clientReceiveTime, isSelected, onClick, departed = false }: Props) {
  const { ttl_expires_at: ttlExpiresAt } = run;
  const snapshot = useMemo(
    () => ttlExpiresAt
      ? { ttlExpiresAt, serverDateHeader: serverDate, fetchStart, clientReceiveTime }
      : null,
    [ttlExpiresAt, serverDate, fetchStart, clientReceiveTime],
  );
  const { remainingMs } = useTTL(snapshot);
  const quorum = (run.quorum_threshold ?? 1) > 1;

  return (
    <TR
      onClick={onClick}
      data-selected={isSelected || undefined}
      data-departed={departed || undefined}
      className={cn(
        'cursor-pointer border-l-4 max-md:border-l-4',
        departed ? 'border-l-line max-md:border-l-line' : RISK_TIER_BORDER[run.risk_tier],
        isSelected ? 'bg-brand-violet/10' : 'hover:bg-surface-2 focus-within:bg-surface-2',
      )}
    >
      <TD className="max-md:pb-2">
        <div className="flex flex-wrap items-center gap-2">
          {/* Keyboard entry point; a row click still opens the panel too. */}
          <button
            type="button"
            data-row-open={run.correlation_id}
            aria-label={`Open ${safeString(run.tool_name)} requested by ${safeString(run.actor_id)}${departed ? ', no longer pending' : ''}${run.verified === false ? ', can’t be verified' : ''}`}
            onClick={(e) => { e.stopPropagation(); onClick(); }}
            className={cn(rowOpenButton, 'text-fg [overflow-wrap:anywhere]')}
          >
            <SafeText text={run.tool_name} breakAfter="_" />
          </button>
          {actionClass && <Badge tone={ACTION_CLASS_TONE[actionClass]}>{actionClass}</Badge>}
          {run.verified === false && <span data-unverified><Badge tone="danger">Can’t be verified</Badge></span>}
        </div>
      </TD>
      <TD label="Agent" className="font-mono text-xs text-fg-muted [overflow-wrap:anywhere]"><SafeText text={run.actor_id} /></TD>
      <TD label="Target" className="font-mono text-xs text-fg">
        {run.target
          ? <span data-target className="min-w-0 [overflow-wrap:anywhere] max-md:text-right"><SafeText text={run.target} breakAfter="/" /></span>
          : <span className="text-fg-subtle" aria-label="Not available">—</span>}
      </TD>
      <TD label="Risk">
        <Badge tone={RISK_TONE[run.risk_tier]}>{RISK_SHORT[run.risk_tier]}</Badge>
      </TD>
      <TD label="Time left" className="min-w-[7rem]">
        {/* One fixed-height box for every state. Left to the text line, the ring's
            monospace text and the label sit differently (23px vs 21px), so a
            departed row was 2px shorter and the rows below moved. 23px keeps every
            row at its usual 48px. (Narrow screens lay cells out with flex, where
            heights already match.) */}
        <span data-time-left className="inline-flex items-center md:flex md:h-[23px]">
          {departed ? (
            <span data-departed-label className="inline-flex h-[18px] items-center gap-1.5 whitespace-nowrap text-xs font-medium text-fg">
              <svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
                <circle cx="10" cy="10" r="7.5" /><path d="M6.5 10h7" />
              </svg>
              No longer pending
            </span>
          ) : ttlExpiresAt ? <TTLRing remainingMs={remainingMs} totalMs={ttlWindowMs(run)} /> : <span className="text-fg-subtle">—</span>}
        </span>
      </TD>
      <TD label="Votes" className="text-xs">
        {quorum ? (
          <Badge tone="brand">{run.votes_so_far ?? 0}/{run.quorum_threshold} votes</Badge>
        ) : (
          <span className="text-fg-subtle">—</span>
        )}
      </TD>
    </TR>
  );
}
