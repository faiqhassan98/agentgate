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

export const rowOpenButton =
  'rounded text-left font-mono hover:underline underline-offset-2 focus:outline-none ' +
  'focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-surface';
