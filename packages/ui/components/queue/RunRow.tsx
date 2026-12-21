'use client';

import { useMemo } from 'react';
import { useTTL } from '@/lib/useTTL';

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

const RISK_TIER_LABEL: Record<1 | 2 | 3, string> = {
  1: 'Low',
  2: 'Medium',
  3: 'High',
};

const RISK_TIER_BORDER: Record<1 | 2 | 3, string> = {
  1: 'border-l-[#166534] dark:border-l-[#4ade80]',
  2: 'border-l-[#92400e] dark:border-l-[#fbbf24]',
  3: 'border-l-[#991b1b] dark:border-l-[#f87171]',
};

const RISK_TIER_TEXT: Record<1 | 2 | 3, string> = {
  1: 'text-[#166534] dark:text-[#4ade80]',
  2: 'text-[#92400e] dark:text-[#fbbf24]',
  3: 'text-[#991b1b] dark:text-[#f87171]',
};

function formatTTL(ms: number): string {
  if (ms <= 0) return 'Expired';
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  if (h > 0) return `${h}h ${m % 60}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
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
      aria-selected={isSelected}
      className={`cursor-pointer motion-safe:transition-colors motion-safe:duration-150 border-l-4 ${RISK_TIER_BORDER[run.risk_tier]} ${
        isSelected
          ? 'bg-indigo-50 dark:bg-indigo-950/40'
          : 'hover:bg-zinc-50 dark:hover:bg-zinc-800/50'
      }`}
    >
      <td className="px-4 py-3 font-mono text-zinc-900 dark:text-zinc-50">{run.tool_name}</td>
      <td className="px-4 py-3 font-mono text-zinc-600 dark:text-zinc-400">{run.actor_id}</td>
      <td className={`px-4 py-3 font-medium ${RISK_TIER_TEXT[run.risk_tier]}`}>
        {RISK_TIER_LABEL[run.risk_tier]}
      </td>
      <td className={`px-4 py-3 font-mono text-xs ${expired ? 'text-[#991b1b] dark:text-[#f87171]' : 'text-zinc-700 dark:text-zinc-300'}`}>
        {run.ttl_expires_at ? formatTTL(remainingMs) : '—'}
      </td>
      <td className="px-4 py-3 text-xs text-zinc-500 dark:text-zinc-400">
        {new Date(run.created_at).toLocaleString()}
      </td>
      <td className="px-4 py-3 text-xs">
        {(run.quorum_threshold ?? 1) > 1 ? (
          <span className="inline-flex items-center rounded-full px-2 py-0.5 font-medium bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
            {run.votes_so_far ?? 0}/{run.quorum_threshold} votes
          </span>
        ) : (
          <span className="text-zinc-400 dark:text-zinc-600">—</span>
        )}
      </td>
    </tr>
  );
}
