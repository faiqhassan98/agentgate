import { cn } from '@/lib/cn';
import { TTL_LOW_MS, formatTTL } from '@/lib/runDisplay';

interface Props {
  remainingMs: number;
  /** Whole TTL window (ttl_expires_at − created_at); null draws a full ring. */
  totalMs: number | null;
  size?: number;
  className?: string;
}

/**
 * Countdown ring plus the time as text. Low and expired states are also
 * written out ("low", "Expired") with an icon, never colour alone.
 */
export function TTLRing({ remainingMs, totalMs, size = 18, className }: Props) {
  const expired = remainingMs <= 0;
  const low = !expired && remainingMs < TTL_LOW_MS;
  const fraction = expired ? 0 : totalMs && totalMs > 0 ? Math.min(1, remainingMs / totalMs) : 1;
  const r = 7;
  const c = 2 * Math.PI * r;
  // Remaining arc: brand violet, amber when low, on a neutral track (both themes).
  const arc = expired ? 'stroke-danger' : low ? 'stroke-warning' : 'stroke-brand-violet';

  return (
    <span
      data-ttl={expired ? 'expired' : low ? 'low' : 'ok'}
      className={cn('inline-flex items-center gap-2 whitespace-nowrap font-mono text-xs tabular-nums', className)}
    >
      <svg width={size} height={size} viewBox="0 0 18 18" aria-hidden="true" className="shrink-0 -rotate-90">
        <circle cx="9" cy="9" r={r} fill="none" className="stroke-line-strong" strokeWidth="2.2" />
        <circle
          cx="9" cy="9" r={r} fill="none" className={cn(arc, 'motion-safe:transition-[stroke-dashoffset] motion-safe:duration-1000 motion-safe:ease-linear')}
          strokeWidth="2.2" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - fraction)}
        />
      </svg>
      <span className={cn(expired ? 'text-danger' : low ? 'text-warning font-semibold' : 'text-fg')}>{formatTTL(remainingMs)}</span>
      {low && (
        <span className="inline-flex items-center gap-1 rounded bg-warning/10 px-1 py-px font-sans text-[11px] font-medium text-warning">
          <svg width="11" height="11" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
            <circle cx="10" cy="10" r="7.5" /><path d="M10 6v4.5l2.5 1.5" />
          </svg>
          low
        </span>
      )}
    </span>
  );
}
