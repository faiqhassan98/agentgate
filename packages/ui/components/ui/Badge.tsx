import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

export type BadgeTone = 'neutral' | 'success' | 'warning' | 'danger' | 'brand';

/** Chip and dot classes per tone, shared with status chips that can't be a <Badge> (e.g. focusable ones). */
export const BADGE_TONE: Record<BadgeTone, { chip: string; dot: string }> = {
  neutral: { chip: 'text-fg-muted bg-surface-2 ring-line-strong', dot: 'bg-fg-subtle' },
  success: { chip: 'text-success bg-success/10 ring-success/25', dot: 'bg-success' },
  warning: { chip: 'text-warning bg-warning/10 ring-warning/25', dot: 'bg-warning' },
  danger: { chip: 'text-danger bg-danger/10 ring-danger/25', dot: 'bg-danger' },
  brand: { chip: 'text-brand-violet bg-brand-violet/10 ring-brand-violet/25', dot: 'bg-brand-violet' },
};

interface Props {
  tone?: BadgeTone;
  /** Always a text label: status is never shown by colour alone. */
  children: ReactNode;
  dot?: boolean;
  className?: string;
}

export function Badge({ tone = 'neutral', children, dot = false, className }: Props) {
  const t = BADGE_TONE[tone];
  return (
    <span className={cn('inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset whitespace-nowrap', t.chip, className)}>
      {dot && <span aria-hidden="true" className={cn('h-1.5 w-1.5 rounded-full', t.dot)} />}
      {children}
    </span>
  );
}
