import { createHash, createHmac } from 'node:crypto';

export const MAX_DEPTH = 20;
export const MAX_BYTES = 256 * 1024;

/**
 * Deterministic JSON: sorted object keys, no whitespace, rejects values that
 * JSON cannot represent faithfully. Same input → same bytes, always.
 */
export function canonicalize(value: unknown, depth = 0): string {
  if (depth > MAX_DEPTH) throw new Error('canonicalize: max depth exceeded');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new Error('canonicalize: non-finite number');
      return JSON.stringify(value);
    case 'string': return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) return '[' + value.map(v => canonicalize(v, depth + 1)).join(',') + ']';
      if (value instanceof Date) return JSON.stringify(value.toISOString());
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj).filter(k => obj[k] !== undefined).sort();
      return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalize(obj[k], depth + 1)).join(',') + '}';
    }
    default:
      throw new Error(`canonicalize: unsupported type ${typeof value}`);
  }
}

/** Hashes an already-canonicalized string. Caller is responsible for the size check. */
export function hashCanonical(canonical: string): string {
  return createHash('sha256').update(canonical).digest('hex');
}

export function payloadHash(payload: unknown): string {
  const s = canonicalize(payload);
  if (Buffer.byteLength(s) > MAX_BYTES) throw new Error('payload too large');
  return hashCanonical(s);
}

/**
 * Binding hash: sha256(canonicalize({ v:1, catalog_version, payload, tool_name })).
 * The v:1 envelope provides domain separation for future receipt signing.
 * Covers tool identity and catalog version so an approver cannot have their
 * approval silently redirected to a different tool or a stale catalog.
 */
export function bindingHash(toolName: string, catalogVersion: string | null, payload: unknown): string {
  const s = canonicalize({ v: 1, catalog_version: catalogVersion, payload, tool_name: toolName });
  return hashCanonical(s);
}

export function hmacHex(key: string, data: string): string {
  return createHmac('sha256', key).update(data).digest('hex');
}
