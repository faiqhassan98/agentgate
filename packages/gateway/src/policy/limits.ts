import type { ActionClass } from '../tools/registry';

export const ESCALATION_CAP = 10;
export const ESCALATION_WINDOW_MS = 5 * 60 * 1000;

export const GRIND_CAP = 50;
export const GRIND_WINDOW_MS = 10 * 60 * 1000;

/** Cheap pre-INSERT guard: 2× GRIND_CAP over the same window. */
export const PRE_CHECK_CAP = 100;
export const PRE_CHECK_WINDOW_MS = 10 * 60_000;

export const MISMATCH_CAP = 10;
export const MISMATCH_WINDOW_MS = 5 * 60_000;

export const RATE_CAPS: Record<ActionClass, number> = {
  read: 100,
  write: 20,
  destructive: 5,
};
