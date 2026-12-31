import { SafeMessageError } from '../logging/safeError';

/** Fixed messages; never quotes the value. */
export class JsonbUnsafeError extends SafeMessageError {
  constructor(message: string) {
    super(message);
    this.name = 'JsonbUnsafeError';
  }
}

const MAX_DEPTH = 20;

/**
 * Iteratively traverses `value` and throws JsonbUnsafeError if any string
 * contains a NUL byte (U+0000) or a lone surrogate, or if the nesting depth
 * exceeds MAX_DEPTH. The depth cap also terminates cyclic objects safely.
 */
export function assertJsonbSafe(value: unknown): void {
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length) {
    const item = stack.pop()!;
    const [node, depth] = item;
    if (depth > MAX_DEPTH) {
      throw new JsonbUnsafeError(`value exceeds maximum nesting depth of ${MAX_DEPTH}`);
    }
    if (typeof node === 'string') {
      if (node.includes('\u0000')) {
        throw new JsonbUnsafeError('value contains a NUL byte (U+0000)');
      }
      if (!node.isWellFormed()) {
        throw new JsonbUnsafeError('value contains a lone surrogate');
      }
    } else if (node !== null && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        if (k.includes('\u0000')) {
          throw new JsonbUnsafeError('object key contains a NUL byte (U+0000)');
        }
        if (!k.isWellFormed()) {
          throw new JsonbUnsafeError('object key contains a lone surrogate');
        }
        stack.push([v, depth + 1]);
      }
    }
  }
}

/**
 * True if `value` nests at most `maxDepth` levels (objects and arrays). Never goes
 * deeper than that, so it is safe on anything node-postgres can return (jsonb up to
 * ~16k levels deep), which JSON.stringify can't serialize (it overflows the stack at a
 * few thousand). Keeps no list of what is left to visit: an array can have millions of
 * elements (docs/operations.md, "Memory").
 */
export function nestsWithin(value: unknown, maxDepth: number): boolean {
  if (value === null || typeof value !== 'object') return true;
  if (maxDepth <= 0) return false;
  const values = Array.isArray(value) ? value as unknown[] : Object.values(value);
  for (let i = 0; i < values.length; i++) {
    if (!nestsWithin(values[i], maxDepth - 1)) return false;
  }
  return true;
}
