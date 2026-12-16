import { ReasonCode } from '@gateway/errors/codes';
import type { ActionClass } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';

export function actionClassRule(actionClass: ActionClass): PolicyVerdict {
  if (actionClass === 'destructive') {
    return { rule: 'actionClass', outcome: 'block', reason: ReasonCode.BLOCKED_DESTRUCTIVE };
  }
  if (actionClass === 'write') {
    return { rule: 'actionClass', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION };
  }
  return { rule: 'actionClass', outcome: 'allow' };
}
