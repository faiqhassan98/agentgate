import { ReasonCode } from '@gateway/errors/codes';
import type { ToolCatalog } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';

/** Validates payload against the tool's compiled JSON Schema. Fails closed: missing schema → block. */
export function parameterSchemaRule(toolName: string, payload: unknown, catalog: ToolCatalog): PolicyVerdict {
  const validate = catalog.getValidator(toolName);
  if (!validate) {
    return { rule: 'parameterSchema', outcome: 'block', reason: ReasonCode.BLOCKED_SCHEMA_INVALID };
  }
  const valid = validate(payload);
  if (!valid) {
    return { rule: 'parameterSchema', outcome: 'block', reason: ReasonCode.BLOCKED_SCHEMA_INVALID };
  }
  return { rule: 'parameterSchema', outcome: 'allow' };
}
