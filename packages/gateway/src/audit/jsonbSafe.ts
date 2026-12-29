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
 * True if `value` nests at most `maxDepth` levels (objects and arrays). Iterative:
 * safe on anything node-postgres can return (jsonb up to ~16k levels deep), which
 * JSON.stringify can't serialize (it overflows the stack at a few thousand).
 */
export function nestsWithin(value: unknown, maxDepth: number): boolean {
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length) {
    const [node, depth] = stack.pop()!;
    if (node === null || typeof node !== 'object') continue;
    if (depth >= maxDepth) return false;
    for (const v of Object.values(node as Record<string, unknown>)) stack.push([v, depth + 1]);
  }
  return true;
}
