'use client';

import { useState } from 'react';
import { JsonText } from '@/components/ui/SafeText';

interface Props {
  payload: Record<string, unknown>;
}

export function RawPayloadToggle({ payload }: Props) {
  const [open, setOpen] = useState(false);

  return (
    <div className="mt-4">
      <button
        onClick={() => setOpen(o => !o)}
        aria-expanded={open}
        className="rounded text-xs text-fg-muted underline underline-offset-2 hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-surface motion-safe:transition-colors motion-safe:duration-150"
      >
        {open ? 'Hide raw payload' : 'Show raw payload'}
      </button>
      {open && (
        <pre className="mt-2 overflow-x-auto rounded-md border border-line bg-surface-2 p-3 font-mono text-xs text-fg">
          <JsonText value={payload} />
        </pre>
      )}
    </div>
  );
}
