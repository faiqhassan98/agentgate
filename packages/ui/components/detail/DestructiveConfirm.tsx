'use client';

import type { ReactNode } from 'react';
import { Button } from '@/components/ui/Button';
import { SafeText } from '@/components/ui/SafeText';

/** Approve for a destructive action is enabled only when the tool name is typed exactly. */
export function isDestructiveConfirmed(toolName: string, typed: string): boolean {
  return typed === toolName;
}

interface Props {
  toolName: string;
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
}

/**
 * Type-to-confirm box. Compact so it fits the panel's fixed footer next to the
 * danger Approve, which checks isDestructiveConfirmed.
 */
export function DestructiveConfirm({ toolName, value, onChange, disabled = false }: Props) {
  return (
    <div data-destructive-confirm className="rounded-md border border-danger/40 bg-danger/5 p-3">
      <label htmlFor="destructive-confirm" className="mb-1.5 flex flex-wrap items-center gap-x-1.5 text-xs text-fg">
        <span className="flex items-center gap-1.5 font-medium text-danger"><WarningIcon />Destructive.</span>
        <span>Type <code className="rounded bg-surface-2 px-1 font-mono text-fg"><SafeText text={toolName} /></code> to enable approve</span>
      </label>
      <input
        id="destructive-confirm"
        type="text"
        value={value}
        onChange={e => onChange(e.target.value)}
        disabled={disabled}
        aria-label="Type the tool name to confirm"
        autoComplete="off"
        spellCheck={false}
        className="w-full rounded-md border border-field bg-surface px-3 py-1.5 font-mono text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus disabled:opacity-60"
      />
    </div>
  );
}

export function WarningIcon() {
  return (
    <svg data-icon="warning" width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0">
      <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
    </svg>
  );
}

/** Solid danger Approve with a warning icon, so the difference isn't colour alone. */
export function DangerApproveButton({ onClick, disabled, busy, loading, children }: {
  onClick: () => void; disabled: boolean; busy?: boolean; loading?: boolean; children: ReactNode;
}) {
  return (
    <Button variant="danger" onClick={onClick} disabled={disabled} busy={busy} loading={loading}>
      {!loading && <WarningIcon />}
      {children}
    </Button>
  );
}
