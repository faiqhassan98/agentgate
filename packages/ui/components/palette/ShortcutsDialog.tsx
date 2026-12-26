'use client';

import { Modal } from '@/components/ui/Modal';
import { paletteShortcutLabel } from '@/lib/keyboard';

/** "?" — lists the keyboard shortcuts. None of them approves or rejects. */
export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const rows: Array<[string, string]> = [
    [paletteShortcutLabel(), 'Command palette: go to a page, find a run, switch theme'],
    ['j / k', 'Next / previous row in Queue and History'],
    ['Enter', 'Open the focused row'],
    ['Esc', 'Close the open panel or dialog'],
    ['?', 'Show this list'],
  ];
  return (
    <Modal open={open} onClose={onClose} title="Keyboard shortcuts" dataAttr="shortcuts-dialog">
      <div className="px-5 py-4">
        <dl className="divide-y divide-line">
          {rows.map(([keys, what]) => (
            <div key={keys} className="flex items-baseline justify-between gap-4 py-2 text-sm">
              <dt className="shrink-0"><kbd className="whitespace-nowrap rounded border border-line-strong bg-surface-2 px-1.5 py-0.5 font-mono text-xs text-fg">{keys}</kbd></dt>
              <dd className="text-right text-fg-muted">{what}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-3 text-xs text-fg-muted">
          Single-key shortcuts are off while you type in a field and while a panel or dialog is open.
          Approving and rejecting always take a click in the decision panel; no key does it.
        </p>
        <div className="mt-4 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm text-fg hover:bg-surface-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
          >
            Close
          </button>
        </div>
      </div>
    </Modal>
  );
}
