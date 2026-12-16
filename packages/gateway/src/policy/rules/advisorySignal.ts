import { ReasonCode } from '@gateway/errors/codes';
import type { PolicyVerdict } from '../types';

/** Can only return allow or escalate — never block (security invariant 1). */
export function advisorySignalRule(
  signal: { confidence: number } | undefined,
  threshold: number,
): PolicyVerdict {
  if (!signal) {
    return { rule: 'advisorySignal', outcome: 'allow' };
  }
  if (signal.confidence < threshold) {
    return { rule: 'advisorySignal', outcome: 'escalate', reason: ReasonCode.ESCALATED_ADVISORY_SIGNAL };
  }
  return { rule: 'advisorySignal', outcome: 'allow' };
}
