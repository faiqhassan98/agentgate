export const FAILURE_MESSAGE_MAX = 300;

/**
 * Makes an upstream error message safe to store and return: control characters become
 * spaces, whitespace runs collapse, lone surrogates are replaced, and the result is cut
 * to FAILURE_MESSAGE_MAX code points. Character loop, no regex, so input size can't matter.
 */
export function sanitizeFailureMessage(raw: string): string {
  let out = '';
  let pendingSpace = false;
  let count = 0;
  for (const ch of raw.toWellFormed()) {
    const code = ch.codePointAt(0)!;
    const isSpace = code <= 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029;
    if (isSpace) {
      pendingSpace = out.length > 0;
      continue;
    }
    if (pendingSpace) {
      if (count + 1 >= FAILURE_MESSAGE_MAX) break;
      out += ' ';
      count++;
      pendingSpace = false;
    }
    if (count >= FAILURE_MESSAGE_MAX) break;
    out += ch;
    count++;
  }
  return out;
}
