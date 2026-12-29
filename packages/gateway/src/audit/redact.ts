import { createHmac } from 'node:crypto';
import { hasPiiPattern } from '../policy/rules/piiFieldCheck';
import type { ToolDef } from '../tools/registry';
import { SafeMessageError } from '../logging/safeError';

const MAX_DEPTH = 20;

function makeToken(hmacKey: string, value: unknown): string {
  const hex = createHmac('sha256', hmacKey).update(JSON.stringify(value)).digest('hex');
  return 'hmac:' + hex.slice(0, 16);
}

/** Extracts placeholder names from a resourceKey template like "{owner}/{repo}". */
function extractPlaceholders(template: string): string[] {
  const names: string[] = [];
  let i = 0;
  while (i < template.length) {
    const start = template.indexOf('{', i);
    if (start === -1) break;
    const end = template.indexOf('}', start + 1);
    if (end === -1) break;
    names.push(template.slice(start + 1, end));
    i = end + 1;
  }
  return names;
}

type Context = 'plain' | 'redact';

type StackEntry = {
  value: unknown;
  context: Context;
  /** schema.properties of the current object level, or null when no schema is available. */
  schemaProps: Record<string, unknown> | null;
  /** Top-level plain keys for this object level, or null when not applicable. */
  plainKeys: Set<string> | null;
  depth: number;
  resultSetter: (v: unknown) => void;
};

/**
 * Iteratively walks `payload` and replaces every value according to the redaction rule:
 *
 * - Fields in `toolDef.auditPlainFields`, `resourceField`, or `resourceKey` placeholders
 *   are "plain": string values pass through unless the PII detector fires, in which case
 *   they are tokenized. Numbers and booleans on plain fields are kept.
 * - All other fields (strings, numbers, booleans) are replaced with
 *   `"hmac:<first 16 hex of HMAC-SHA256(hmacKey, JSON.stringify(value))>"`.
 * - Object keys that are NOT in `schema.properties` are themselves tokenized
 *   (attacker-chosen keys from invalid payloads must not appear in audit logs).
 * - Unknown tool (`toolDef === null`): every key name and value is tokenized.
 * - Arrays: each element is processed under the same context as the array.
 * - Max depth: 20 (same as assertJsonbSafe). Throws if exceeded.
 */
export function redactPayload(
  payload: unknown,
  toolDef: ToolDef | null,
  hmacKey: string,
): unknown {
  let topSchemaProps: Record<string, unknown> | null = null;
  let topPlainKeys: Set<string> | null = null;

  if (toolDef !== null) {
    const sp = (toolDef.schema as Record<string, unknown>).properties;
    if (sp && typeof sp === 'object' && !Array.isArray(sp)) {
      topSchemaProps = sp as Record<string, unknown>;
    }
    const plain = new Set<string>(toolDef.auditPlainFields ?? []);
    if (toolDef.resourceField) plain.add(toolDef.resourceField);
    if (toolDef.resourceKey) {
      for (const name of extractPlaceholders(toolDef.resourceKey)) plain.add(name);
    }
    topPlainKeys = plain;
  }

  let result: unknown = undefined;

  const stack: StackEntry[] = [{
    value: payload,
    context: 'redact',
    schemaProps: topSchemaProps,
    plainKeys: topPlainKeys,
    depth: 0,
    resultSetter: (v) => { result = v; },
  }];

  while (stack.length > 0) {
    const entry = stack.pop()!;
    const { value, context, schemaProps, plainKeys, depth, resultSetter } = entry;

    if (depth > MAX_DEPTH) throw new SafeMessageError('redactPayload: max depth exceeded');

    if (value === null || value === undefined) {
      resultSetter(null);
      continue;
    }

    if (typeof value === 'string') {
      if (context === 'plain' && !hasPiiPattern(value)) {
        resultSetter(value);
      } else {
        resultSetter(makeToken(hmacKey, value));
      }
      continue;
    }

    if (typeof value === 'boolean' || typeof value === 'number') {
      if (context === 'plain') {
        resultSetter(value);
      } else {
        resultSetter(makeToken(hmacKey, value));
      }
      continue;
    }

    if (Array.isArray(value)) {
      const arr: unknown[] = new Array(value.length);
      resultSetter(arr);
      for (let i = 0; i < value.length; i++) {
        const idx = i;
        stack.push({
          value: value[i],
          context,
          schemaProps: null,
          plainKeys: null,
          depth: depth + 1,
          resultSetter: (v) => { arr[idx] = v; },
        });
      }
      continue;
    }

    if (typeof value === 'object') {
      const obj = value as Record<string, unknown>;
      const outObj: Record<string, unknown> = {};
      resultSetter(outObj);

      for (const [k, v] of Object.entries(obj)) {
        let outKey: string;
        let childContext: Context;
        let childSchemaProps: Record<string, unknown> | null = null;

        if (schemaProps !== null && k in schemaProps) {
          outKey = k;
          childContext = (plainKeys !== null && plainKeys.has(k)) ? 'plain' : 'redact';
          // Propagate nested schema for known fields that have nested properties.
          const kSchema = schemaProps[k];
          if (kSchema && typeof kSchema === 'object' && !Array.isArray(kSchema)) {
            const kProps = (kSchema as Record<string, unknown>).properties;
            if (kProps && typeof kProps === 'object' && !Array.isArray(kProps)) {
              childSchemaProps = kProps as Record<string, unknown>;
            }
          }
        } else {
          // Unknown key (no schema, or key not in schema.properties): tokenize key name.
          outKey = makeToken(hmacKey, k);
          childContext = 'redact';
        }

        const capturedKey = outKey;
        stack.push({
          value: v,
          context: childContext,
          schemaProps: childSchemaProps,
          plainKeys: null, // auditPlainFields only applies at the top level
          depth: depth + 1,
          resultSetter: (vv) => { outObj[capturedKey] = vv; },
        });
      }
      continue;
    }

    // Fallback for unexpected types: tokenize.
    resultSetter(makeToken(hmacKey, value));
  }

  return result;
}
