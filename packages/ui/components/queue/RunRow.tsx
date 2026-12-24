'use client';

import { useMemo } from 'react';
import { useTTL } from '@/lib/useTTL';
import { cn } from '@/lib/cn';
import { Badge } from '@/components/ui/Badge';
import { RISK_SHORT, RISK_TONE, rowOpenButton } from '@/lib/runDisplay';

interface Run {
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
}

interface Props {
  run: Run;
  serverDate: string | null;
  fetchStart: number;
  clientReceiveTime: number;
  isSelected: boolean;
  onClick: () => void;
}

// Left accent stripe; the risk is also written out in its own column.
const RISK_TIER_BORDER: Record<1 | 2 | 3, string> = {
  1: 'border-l-success',
  2: 'border-l-warning',
  3: 'border-l-danger',
};

function pad2(n: number): string { return String(n).padStart(2, '0'); }

function formatTTL(ms: number): string {
  if (ms <= 0) return 'Expired';
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  if (h > 0) return `${h}h ${pad2(m % 60)}m`;
  if (m > 0) return `${m}m ${pad2(s % 60)}s`;
  return `${s}s`;
}

export function RunRow({ run, serverDate, fetchStart, clientReceiveTime, isSelected, onClick }: Props) {
  const { ttl_expires_at: ttlExpiresAt } = run;
  const snapshot = useMemo(
    () => ttlExpiresAt
      ? { ttlExpiresAt, serverDateHeader: serverDate, fetchStart, clientReceiveTime }
      : null,
    [ttlExpiresAt, serverDate, fetchStart, clientReceiveTime],
  );
  const { remainingMs, expired } = useTTL(snapshot);

  return (
    <tr
      onClick={onClick}
      data-selected={isSelected || undefined}
      className={cn(
        'cursor-pointer border-l-4 motion-safe:transition-colors motion-safe:duration-150',
        RISK_TIER_BORDER[run.risk_tier],
        isSelected ? 'bg-brand-violet/10' : 'hover:bg-surface-2',
      )}
    >
      <td className="px-4 py-3">
        {/* Keyboard entry point; a row click still opens the panel too. */}
        <button
          type="button"
          data-row-open={run.correlation_id}
          aria-label={`Open ${run.tool_name} requested by ${run.actor_id}`}
          onClick={(e) => { e.stopPropagation(); onClick(); }}
          className={cn(rowOpenButton, 'text-fg')}
        >
          {run.tool_name}
        </button>
      </td>
      <td className="px-4 py-3 font-mono text-fg-muted">{run.actor_id}</td>
      <td className="px-4 py-3">
        <Badge tone={RISK_TONE[run.risk_tier]}>{RISK_SHORT[run.risk_tier]}</Badge>
      </td>
      <td className={cn('px-4 py-3 font-mono tabular-nums text-xs min-w-[5.5rem]', expired ? 'text-danger' : 'text-fg')}>
        {run.ttl_expires_at ? formatTTL(remainingMs) : '—'}
      </td>
      <td className="px-4 py-3 tabular-nums text-xs text-fg-muted">
        {new Date(run.created_at).toLocaleString()}
      </td>
      <td className="px-4 py-3 text-xs">
        {(run.quorum_threshold ?? 1) > 1 ? (
          <Badge tone="brand">{run.votes_so_far ?? 0}/{run.quorum_threshold} votes</Badge>
        ) : (
          <span className="text-fg-subtle">—</span>
        )}
      </td>
    </tr>
  );
}
