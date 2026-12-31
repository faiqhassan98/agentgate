import { createHash, createHmac, type Hash, type Hmac } from 'node:crypto';
import { SafeMessageError } from '../logging/safeError';

export const MAX_DEPTH = 20;
export const MAX_BYTES = 256 * 1024;

/**
 * Deterministic JSON: sorted object keys, no whitespace, rejects values that
 * JSON cannot represent faithfully. Same input → same bytes, always.
 */
export function canonicalize(value: unknown, depth = 0): string {
  if (depth > MAX_DEPTH) throw new SafeMessageError('canonicalize: max depth exceeded');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new SafeMessageError('canonicalize: non-finite number');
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
      throw new SafeMessageError(`canonicalize: unsupported type ${typeof value}`);
  }
}

/**
 * canonicalize(value), piece by piece: `write` gets text whose concatenation is
 * exactly canonicalize(value) (property-tested), and it throws for the same
 * values. Hashing a large value this way never holds its whole canonical text (or
 * millions of parts of it) next to the value itself.
 */
export function canonicalizeTo(value: unknown, write: (piece: string) => void, depth = 0): void {
  if (depth > MAX_DEPTH) throw new SafeMessageError('canonicalize: max depth exceeded');
  if (Array.isArray(value)) {
    write('[');
    for (let i = 0; i < value.length; i++) {
      if (i > 0) write(',');
      canonicalizeTo(value[i], write, depth + 1);
    }
    write(']');
    return;
  }
  if (typeof value === 'object' && value !== null && !(value instanceof Date)) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter(k => obj[k] !== undefined).sort();
    write('{');
    for (let i = 0; i < keys.length; i++) {
      write((i > 0 ? ',' : '') + JSON.stringify(keys[i]!) + ':');
      canonicalizeTo(obj[keys[i]!], write, depth + 1);
    }
    write('}');
    return;
  }
  write(canonicalize(value, depth));
}

/** Text handed to a hash at a time. */
const HASH_CHUNK = 64 * 1024;

function hashCanonicalOf(h: Hash | Hmac, value: unknown): string {
  let buf = '';
  canonicalizeTo(value, piece => {
    buf += piece;
    if (buf.length >= HASH_CHUNK) { h.update(buf); buf = ''; }
  });
  return h.update(buf).digest('hex');
}

/** hmacHex(key, canonicalize(value)), without building the canonical text. Throws as canonicalize does. */
export function hmacCanonical(key: string, value: unknown): string {
  return hashCanonicalOf(createHmac('sha256', key), value);
}

/** True if `value` can be canonicalized at `depth`. Never throws. */
export function canonicalizable(value: unknown, depth = 0): boolean {
  try {
    canonicalizeTo(value, () => undefined, depth);
    return true;
  } catch {
    return false;
  }
}

/** Hashes an already-canonicalized string. Caller is responsible for the size check. */
export function hashCanonical(canonical: string): string {
  return createHash('sha256').update(canonical).digest('hex');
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

/**
 * The hash recorded in a run's HMAC'd 'executed' event for the redacted
 * execution result stored on the row (result_hash). Evidence export includes
 * the row's execution_result only when it still has this hash. Null if the
 * value can't be canonicalized.
 */
export function resultHash(value: unknown): string | null {
  try {
    return hashCanonicalOf(createHash('sha256'), value);
  } catch {
    return null;
  }
}

/**
 * A connector failure message's MAC, for the HMAC'd failure event. The message
 * itself stays out of the audit log (it is connector text, kept with the run
 * and purged with it); the MAC proves the row's copy wasn't rewritten, and
 * unlike a plain hash it can't be used to confirm a guessed message without
 * the audit key. `key`: the audit key the event is written with.
 */
export function failureMessageMac(key: string, message: string): string {
  return createHmac('sha256', key).update('pactra:failure_message:v1\0').update(message, 'utf8').digest('hex');
}
