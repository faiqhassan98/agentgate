import { ReasonCode } from '@gateway/errors/codes';
import { blocksEveryCall, type ToolCatalog } from '@gateway/tools/registry';
import type { PolicyVerdict } from '../types';

/** Resolves a composite key template like "{owner}/{repo}" against the payload.
 *  Returns null if any placeholder field is missing or not a string.
 *
 *  Uses a single template.replace() call with a function replacer so that
 *  special replacement patterns ($&, $', $`, $$) in payload values are treated
 *  as literal characters and are never re-scanned. */
function resolveResourceKey(template: string, payload: unknown): string | null {
  const p = payload as Record<string, unknown> | null | undefined;
  if (!p) return null;
  // Template comes from the trusted catalog, not from user input.
  // Bounded quantifier: field name 1–64 chars.
  const PLACEHOLDER = /\{([A-Za-z_][A-Za-z0-9_]{0,63})\}/g;
  let failed = false;
  const result = template.replace(PLACEHOLDER, (_match, field: string) => {
    const val = p[field];
    if (val === undefined || val === null || typeof val !== 'string') {
      failed = true;
      return '';
    }
    return val;
  });
  return failed ? null : result;
}

/**
 * Checks payload against the tool's resource allowlist.
 *
 * - If the tool defines resourceKey, the template is resolved from the payload
 *   and the composite key is checked against resourceAllowlist.
 * - If the tool defines resourceField, payload[resourceField] is checked.
 * - If neither is set, the rule returns allow.
 *
 * Missing, unresolvable, or disallowed value → block BLOCKED_RESOURCE_NOT_ALLOWED.
 */
export function resourceAllowlistRule(toolName: string, payload: unknown, catalog: ToolCatalog): PolicyVerdict {
  const def = catalog.lookup(toolName);
  if (!def) return { rule: 'resourceAllowlist', outcome: 'allow' };

  // Only a tool with neither resourceKey nor resourceField is allowed without a list check.
  const hasCheck = def.resourceKey !== undefined || def.resourceField !== undefined;
  if (!hasCheck) return { rule: 'resourceAllowlist', outcome: 'allow' };

  // Fail closed on its own, whatever blocksEveryCall says: a checked tool with a missing
  // or empty list never reaches "allow". blocksEveryCall can only add blocks here.
  const { resourceAllowlist } = def;
  if (!resourceAllowlist || resourceAllowlist.length === 0 || blocksEveryCall(def)) {
    return { rule: 'resourceAllowlist', outcome: 'block', reason: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED };
  }

  let resolved: string | null = null;

  if (def.resourceKey !== undefined) {
    resolved = resolveResourceKey(def.resourceKey, payload);
  } else if (def.resourceField !== undefined) {
    const value = (payload as Record<string, unknown>)?.[def.resourceField];
    resolved = typeof value === 'string' ? value : null;
  }

  if (resolved === null || !resourceAllowlist.includes(resolved)) {
    return { rule: 'resourceAllowlist', outcome: 'block', reason: ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED };
  }

  return { rule: 'resourceAllowlist', outcome: 'allow' };
}
