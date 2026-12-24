'use client';

import { useState } from 'react';
import { Button } from '@/components/ui/Button';

interface Props {
  toolName: string;
  bindingHash: string;
  onApprove: (bindingHash: string) => void;
  onReject: (rejectionNote: string) => void;
  disabled: boolean;
}

export function DestructiveConfirm({ toolName, bindingHash, onApprove, onReject, disabled }: Props) {
  const [confirmInput, setConfirmInput] = useState('');
  const [rejectionNote, setRejectionNote] = useState('');
  const isConfirmed = confirmInput === toolName;

  return (
    <div className="space-y-4 rounded-lg border border-danger/40 bg-danger/5 p-4">
      <p className="text-sm font-medium text-danger">
        Destructive action — confirm before approving
      </p>
      <div>
        <label
          htmlFor="destructive-confirm"
          className="mb-1 block text-xs text-fg-muted"
        >
          Type <code className="rounded bg-surface-2 px-1 font-mono text-fg">{toolName}</code> to enable approve
        </label>
        <input
          id="destructive-confirm"
          type="text"
          value={confirmInput}
          onChange={e => setConfirmInput(e.target.value)}
          aria-label="Type the tool name to confirm"
          autoComplete="off"
          className="w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus font-mono"
        />
      </div>
      <div>
        <label
          htmlFor="destructive-rejection-note"
          className="mb-1 block text-xs text-fg-muted"
        >
          Rejection note (optional)
        </label>
        <textarea
          id="destructive-rejection-note"
          value={rejectionNote}
          onChange={e => setRejectionNote(e.target.value)}
          maxLength={500}
          rows={2}
          aria-describedby="destructive-rejection-note-hint"
          className="w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
        />
        <p id="destructive-rejection-note-hint" className="mt-1 text-xs text-fg-muted">
          Saved permanently in the audit log. Don&apos;t include personal data.
        </p>
      </div>
      <div className="flex gap-3">
        <Button variant="danger" onClick={() => onApprove(bindingHash)} disabled={!isConfirmed || disabled}>
          <svg data-icon="warning" width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
          </svg>
          Approve
        </Button>
        <Button onClick={() => onReject(rejectionNote.trim())} disabled={disabled}>
          Reject
        </Button>
      </div>
    </div>
  );
}
