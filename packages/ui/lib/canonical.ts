/**
 * Browser copy of gateway/src/audit/canonical.ts `canonicalize`: sorted object
 * keys, no whitespace, JSON.stringify for strings and numbers, undefined keys
 * dropped, Dates as ISO strings, max depth 20. It must produce the same bytes
 * as the gateway; the shared receipt vectors (gateway/test/fixtures/
 * receipt-vectors.json) are checked by both packages' tests.
 */
export const MAX_DEPTH = 20;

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
