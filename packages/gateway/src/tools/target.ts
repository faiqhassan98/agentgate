import type { ToolDef } from './registry';

const TOKEN_PREFIX = 'hmac:';

/**
 * The plain value of one top-level field of a redacted payload, or null.
 * Only fields the catalog lists in auditPlainFields count, and only string
 * values the redactor kept: a value it tokenized (PII hit, or a field that was
 * never plain) starts with "hmac:" and is never shown.
 */
function plainField(def: ToolDef, redacted: Record<string, unknown>, field: string): string | null {
  if (!(def.auditPlainFields ?? []).includes(field)) return null;
  const value = redacted[field];
  if (typeof value !== 'string' || value.startsWith(TOKEN_PREFIX)) return null;
  return value;
}

/**
 * The run's target resource (e.g. "demo-org/demo-repo"), built from the tool's
 * resourceKey template or resourceField and the REDACTED payload stored on the
 * run's `proposed` audit event. Never needs the encrypted payload.
 *
 * Returns null whenever any part isn't known to be plain text: unknown tool, no
 * resource definition, a field outside auditPlainFields, or a missing, non-string
 * or tokenized value. Template parsing uses indexOf, not a regex.
 */
export function resolveTarget(def: ToolDef | null, payloadRedacted: unknown): string | null {
  if (def === null) return null;
  if (typeof payloadRedacted !== 'object' || payloadRedacted === null || Array.isArray(payloadRedacted)) return null;
  const redacted = payloadRedacted as Record<string, unknown>;

  if (def.resourceKey !== undefined) {
    const template = def.resourceKey;
    let out = '';
    let i = 0;
    while (i < template.length) {
      const start = template.indexOf('{', i);
      if (start === -1) { out += template.slice(i); break; }
      const end = template.indexOf('}', start + 1);
      if (end === -1) { out += template.slice(i); break; }
      const value = plainField(def, redacted, template.slice(start + 1, end));
      if (value === null) return null;
      out += template.slice(i, start) + value;
      i = end + 1;
    }
    return out;
  }

  if (def.resourceField !== undefined) return plainField(def, redacted, def.resourceField);
  return null;
}
