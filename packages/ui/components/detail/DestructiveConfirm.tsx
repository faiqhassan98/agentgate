'use client';

import { useState } from 'react';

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
    <div className="rounded-md border border-[#991b1b] dark:border-[#f87171] bg-red-50 dark:bg-red-900/10 p-4 space-y-4">
      <p className="text-sm font-medium text-[#991b1b] dark:text-[#f87171]">
        Destructive action — confirm before approving
      </p>
      <div>
        <label
          htmlFor="destructive-confirm"
          className="block text-xs text-zinc-600 dark:text-zinc-400 mb-1"
        >
          Type <code className="font-mono bg-zinc-100 dark:bg-zinc-800 px-1 rounded">{toolName}</code> to enable approve
        </label>
        <input
          id="destructive-confirm"
          type="text"
          value={confirmInput}
          onChange={e => setConfirmInput(e.target.value)}
          aria-label="Type the tool name to confirm"
          autoComplete="off"
          className="w-full rounded border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 px-3 py-2 text-sm font-mono text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300"
        />
      </div>
      <div>
        <label
          htmlFor="destructive-rejection-note"
          className="block text-xs text-zinc-600 dark:text-zinc-400 mb-1"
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
          className="w-full rounded border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 px-3 py-2 text-sm text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300"
        />
        <p id="destructive-rejection-note-hint" className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">
          Saved permanently in the audit log. Don&apos;t include personal data.
        </p>
      </div>
      <div className="flex gap-3">
        <button
          onClick={() => onApprove(bindingHash)}
          disabled={!isConfirmed || disabled}
          className="rounded bg-gradient-to-r from-violet-700 to-brand-700 hover:from-violet-600 hover:to-brand-600 text-white text-sm font-medium py-2 px-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-600 focus-visible:ring-offset-2 disabled:opacity-50 disabled:cursor-not-allowed motion-safe:transition-[background,box-shadow] motion-safe:duration-200 motion-safe:hover:shadow-violet-glow"
        >
          Approve
        </button>
        <button
          onClick={() => onReject(rejectionNote.trim())}
          disabled={disabled}
          className="rounded border border-zinc-300 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 text-sm font-medium py-2 px-4 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 disabled:opacity-50 motion-safe:transition-colors motion-safe:duration-150"
        >
          Reject
        </button>
      </div>
    </div>
  );
}
