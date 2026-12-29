import { LoggedPath, SafeMessageError } from './safeError';

/**
 * The only way an error reaches the logs. It keeps what identifies the error
 * and never what can quote input or data:
 *
 * - name, a short code, and the stack frames (the stack's first line repeats
 *   the message, so it is dropped);
 * - the message only for SafeMessageError (text we wrote, no values);
 * - for Postgres errors: severity, constraint, table, column, schema and
 *   routine (schema names). Never detail, where, hint, query, parameters or
 *   message, which can quote row values;
 * - for system errors: syscall and errno;
 * - SafeMessageError details that are short plain values, and file paths we
 *   wrapped with loggedPath() (see safePath);
 * - cause, to a depth of 3.
 *
 * Messages from JSON.parse, body-parser (`body`), Postgres and everything
 * else are dropped, as is any value thrown that isn't an Error.
 */

const NAME_RE = /^[A-Za-z0-9_.]{1,64}$/;
const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const PLAIN_RE = /^[A-Za-z0-9_.:/-]{1,256}$/;
const SYSCALL_RE = /^[a-z_]{1,32}$/;
const PG_FIELDS = ['severity', 'constraint', 'table', 'column', 'schema', 'routine'] as const;
const MAX_FRAMES = 10;
const MAX_FRAME_LENGTH = 300;
const MAX_MESSAGE_LENGTH = 500;
const MAX_CAUSE_DEPTH = 3;
export const MAX_PATH_LENGTH = 512;
export const PATH_TRUNCATED = '...[truncated]';
// C0 and C1 control characters, DEL, zero-width and bidi formatting characters,
// line and paragraph separators, and the byte-order mark. One character per
// match, no quantifier.
// eslint-disable-next-line no-control-regex
const UNSAFE_PATH_CHAR = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;

export interface SerializedError {
  name: string;
  message?: string;
  code?: string | number;
  pg?: Record<string, string>;
  syscall?: string;
  errno?: number;
  details?: Record<string, string | number | boolean>;
  stack?: string[];
  cause?: SerializedError | { thrown: string };
}

function frames(stack: unknown): string[] | undefined {
  if (typeof stack !== 'string') return undefined;
  const out: string[] = [];
  for (const line of stack.split('\n')) {
    const t = line.trim();
    if (!t.startsWith('at ')) continue;
    out.push(t.length > MAX_FRAME_LENGTH ? t.slice(0, MAX_FRAME_LENGTH) : t);
    if (out.length === MAX_FRAMES) break;
  }
  return out.length ? out : undefined;
}

/** A value safe to log as is: a finite number, a boolean, or a short plain token. */
export function plain(v: unknown): string | number | boolean | undefined {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string' && v.length <= 256 && PLAIN_RE.test(v)) return v;
  return undefined;
}

/**
 * A file path as we log it: at most MAX_PATH_LENGTH characters (cut before it
 * is scanned), with control and invisible formatting characters replaced by
 * '?'. Spaces, quotes, brackets and other ordinary path characters are kept.
 */
export function safePath(v: unknown): string | undefined {
  if (typeof v !== 'string' || v.length === 0) return undefined;
  const long = v.length > MAX_PATH_LENGTH;
  const clean = (long ? v.slice(0, MAX_PATH_LENGTH) : v).replace(UNSAFE_PATH_CHAR, '?');
  return long ? clean + PATH_TRUNCATED : clean;
}

export function serializeError(err: unknown, depth = 0): SerializedError | { thrown: string } {
  if (!(err instanceof Error)) return { thrown: err === null ? 'null' : typeof err };
  const e = err as Error & Record<string, unknown>;
  const out: SerializedError = { name: typeof e.name === 'string' && NAME_RE.test(e.name) ? e.name : 'Error' };

  if (err instanceof SafeMessageError) {
    out.message = err.message.length > MAX_MESSAGE_LENGTH ? err.message.slice(0, MAX_MESSAGE_LENGTH) : err.message;
    if (err.details) {
      const d: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(err.details)) {
        const p = v instanceof LoggedPath ? safePath(v.value) : plain(v);
        if (p !== undefined && NAME_RE.test(k)) d[k] = p;
      }
      if (Object.keys(d).length) out.details = d;
    }
  }

  if (typeof e.code === 'string' && CODE_RE.test(e.code)) out.code = e.code;
  else if (typeof e.code === 'number' && Number.isFinite(e.code)) out.code = e.code;

  // pg's DatabaseError carries severity plus a 5-character SQLSTATE code.
  if (typeof e.severity === 'string' && typeof e.code === 'string' && /^[0-9A-Z]{5}$/.test(e.code)) {
    const pg: Record<string, string> = {};
    for (const f of PG_FIELDS) {
      const v = e[f];
      if (typeof v === 'string' && v.length <= 128 && PLAIN_RE.test(v)) pg[f] = v;
    }
    if (Object.keys(pg).length) out.pg = pg;
  }

  if (typeof e.syscall === 'string' && SYSCALL_RE.test(e.syscall)) out.syscall = e.syscall;
  if (typeof e.errno === 'number' && Number.isFinite(e.errno)) out.errno = e.errno;

  const stack = frames(e.stack);
  if (stack) out.stack = stack;

  if (e.cause !== undefined && depth < MAX_CAUSE_DEPTH) out.cause = serializeError(e.cause, depth + 1);
  return out;
}
