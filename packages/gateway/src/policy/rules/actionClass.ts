import { ReasonCode } from '@gateway/errors/codes';
import type { ActionClass } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';

export function actionClassRule(actionClass: ActionClass): PolicyVerdict {
  if (actionClass === 'destructive') {
    // Escalate rather than block: resourceAllowlistRule runs after this and will
    // block if the target resource is not on the allowlist (the common case).
    // Only if the resource IS allowlisted does the combined verdict become escalate,
    // sending the action to human approval — which is the correct path for a
    // deliberate destructive action against a known, trusted resource.
    return { rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_DESTRUCTIVE_ACTION };
  }
  if (actionClass === 'write') {
    return { rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION };
  }
  return { rule: 'actionClass', outcome: 'allow' };
}
