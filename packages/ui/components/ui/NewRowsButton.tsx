'use client';

import { Button } from './Button';
import { cn } from '@/lib/cn';

/**
 * "Show N new decisions" for a newest-first list whose new rows are being
 * held back (see useHeldNew). It sits in a slot of fixed size that is always
 * there, beside the controls above the table, so it covers nothing and rows
 * never move when it appears. The slot is the live region, so the button's
 * appearance is announced.
 */
export function NewRowsButton({ count, noun, onShow, className }: {
  count: number; noun: readonly [string, string]; onShow: () => void; className?: string;
}) {
  const [one, many] = noun;
  return (
    <div role="status" data-new-rows={count} className={cn('flex h-8 w-56 max-w-full shrink-0 items-center justify-end', className)}>
      {count > 0 && (
        <Button size="sm" onClick={onShow} data-show-new className="whitespace-nowrap">
          <svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M10 16V4M5 9l5-5 5 5" />
          </svg>
          Show {count} new {count === 1 ? one : many}
        </Button>
      )}
    </div>
  );
}
