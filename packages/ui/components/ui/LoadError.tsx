'use client';

import { cn } from '@/lib/cn';
import { Button } from './Button';

interface Props {
  title: string;
  error: unknown;
  onRetry: () => void;
  compact?: boolean;
}

function AlertIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0 mt-0.5 text-danger">
      <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
    </svg>
  );
}

export function LoadError({ title, error, onRetry, compact = false }: Props) {
  const detail = error instanceof Error ? error.message : null;
  return (
    <div
      role="alert"
      className={cn(
        compact
          ? 'mb-4 flex items-center justify-between gap-4 rounded-lg border border-danger/30 bg-danger/10 px-4 py-3 text-sm'
          : 'flex flex-col items-center justify-center py-16 px-4 text-center',
      )}
    >
      <div className={cn('flex gap-2.5', !compact && 'flex-col items-center')}>
        <AlertIcon />
        <div>
          <p className="font-medium text-danger">{title}</p>
          {detail && <p className="mt-1 text-xs text-fg-muted font-mono">{detail}</p>}
        </div>
      </div>
      <Button size="sm" onClick={onRetry} className={cn('shrink-0', !compact && 'mt-4')}>
        Retry
      </Button>
    </div>
  );
}
