import type { ReactNode } from 'react';
import { PAGE_HEADING_ID } from '@/lib/pageHeading';
import { TimeZoneNote } from '@/components/ui/TimeZoneNote';

/**
 * Page h1. Also the focus target when a dialog closes and its opener is gone.
 * `times`: the page shows dates and times, so it says once which clock they're on.
 */
export function PageHeader({ title, description, times = false, children }: {
  title: string; description?: string; times?: boolean; children?: ReactNode;
}) {
  return (
    <div className="mb-6 flex items-start justify-between gap-4">
      <div>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1} className="font-display text-2xl font-semibold leading-tight text-fg focus:outline-none">
          {title}
        </h1>
        {description && <p className="mt-1 text-sm text-fg-muted">{description}</p>}
        {times && <TimeZoneNote />}
      </div>
      {children}
    </div>
  );
}
