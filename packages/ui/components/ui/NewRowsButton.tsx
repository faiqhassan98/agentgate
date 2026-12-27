'use client';

import { Button } from './Button';

/**
 * "Show N new decisions" above a newest-first list whose new rows are being
 * held back (see useHeldNew). The live region is always present, so the
 * button's appearance is announced. It floats over the top of the table and
 * never takes space: rows must not move under the pointer when it appears.
 * The parent must be `relative`.
 */
export function NewRowsButton({ count, noun, onShow }: { count: number; noun: readonly [string, string]; onShow: () => void }) {
  const [one, many] = noun;
  return (
    <div role="status" data-new-rows={count} className={count > 0 ? 'absolute left-1/2 z-10 -translate-x-1/2 translate-y-1.5' : 'sr-only'}>
      {count > 0 && (
        <Button size="sm" onClick={onShow} data-show-new className="shadow-md">
          <svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M10 16V4M5 9l5-5 5 5" />
          </svg>
          Show {count} new {count === 1 ? one : many}
        </Button>
      )}
    </div>
  );
}
