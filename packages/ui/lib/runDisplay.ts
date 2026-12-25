import type { BadgeTone } from '@/components/ui/Badge';

export type RiskTier = 1 | 2 | 3;

export const RISK_TONE: Record<RiskTier, BadgeTone> = { 1: 'success', 2: 'warning', 3: 'danger' };
export const RISK_LABEL: Record<RiskTier, string> = { 1: 'Low risk', 2: 'Medium risk', 3: 'High risk' };
export const RISK_SHORT: Record<RiskTier, string> = { 1: 'Low', 2: 'Medium', 3: 'High' };

const STATE_TONE: Record<string, BadgeTone> = {
  approved: 'success',
  executed: 'success',
  rejected: 'neutral',
  expired: 'warning',
  // May already have taken effect: needs checking, so it is not shown as neutral.
  outcome_unknown: 'warning',
  blocked: 'danger',
  failed: 'danger',
};

export function stateTone(state: string): BadgeTone {
  return STATE_TONE[state] ?? 'neutral';
}

export function stateLabel(state: string): string {
  return state.replace(/_/g, '\u00a0');
}

/** Finds a row's open button by run id (for returning focus after a panel closes). */
export function findRowOpener(id: string): HTMLElement | null {
  const els = document.querySelectorAll<HTMLElement>('[data-row-open]');
  for (const el of els) if (el.dataset['rowOpen'] === id) return el;
  return null;
}

/**
 * The row opener now at position `index` (or the last one if the list got
 * shorter). Rows never reorder, so after a run leaves the list this is the
 * run that was below it. null when the list is empty.
 */
export function rowOpenerAt(index: number): HTMLElement | null {
  const els = document.querySelectorAll<HTMLElement>('[data-row-open]');
  if (els.length === 0 || index < 0) return null;
  return els[Math.min(index, els.length - 1)] ?? null;
}

export const rowOpenButton =
  'rounded text-left font-mono hover:underline underline-offset-2 focus:outline-none ' +
  'focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-surface';

export type ActionClass = 'read' | 'write' | 'destructive';

export function isActionClass(v: unknown): v is ActionClass {
  return v === 'read' || v === 'write' || v === 'destructive';
}

export const ACTION_CLASS_TONE: Record<ActionClass, BadgeTone> = { read: 'neutral', write: 'brand', destructive: 'danger' };

/** Under this, time remaining is flagged "low" (text and icon, not just colour). */
export const TTL_LOW_MS = 2 * 60_000;

function pad2(n: number): string { return String(n).padStart(2, '0'); }

export function formatTTL(ms: number): string {
  if (ms <= 0) return 'Expired';
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  if (h > 0) return `${h}h ${pad2(m % 60)}m`;
  if (m > 0) return `${m}m ${pad2(s % 60)}s`;
  return `${s}s`;
}

export function formatClock(iso: string | Date): string {
  return new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}
