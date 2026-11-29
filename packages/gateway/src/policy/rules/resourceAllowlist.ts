import { ReasonCode } from '../../errors/codes';
import { lookupTool } from '../../tools/registry';
import type { PolicyVerdict } from '../types';

/**
 * Checks payload[resourceField] against the tool's resourceAllowlist.
 * Missing, empty or disallowed value → block BLOCKED_RESOURCE_NOT_ALLOWED.
 */
export function resourceAllowlistRule(toolName: string, payload: unknown): PolicyVerdict {
  const def = lookupTool(toolName);
  if (!def?.resourceField) {
    return { rule: 'resourceAllowlist', outcome: 'allow' };
  }

  const { resourceField, resourceAllowlist } = def;
  if (!resourceAllowlist || resourceAllowlist.length === 0) {
    return { rule: 'resourceAllowlist', outcome: 'block', reason: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED };
  }

  const value = (payload as Record<string, unknown>)?.[resourceField];
  if (!value || typeof value !== 'string' || !resourceAllowlist.includes(value)) {
    return { rule: 'resourceAllowlist', outcome: 'block', reason: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED };
  }

  return { rule: 'resourceAllowlist', outcome: 'allow' };
}
