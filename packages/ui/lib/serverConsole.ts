import { formatWithOptions } from 'node:util';
import { SESSION_COOKIE_NAME } from './session';

/**
 * Server-side console guard for the UI (Node.js runtime only; installed from
 * instrumentation.ts). The UI's own code never logs secrets, but Next.js prints
 * errors itself (failed requests, uncaughtException, unhandledRejection) with
 * their full message, and a message can quote anything: a gateway response, a
 * request body, a header.
 *
 * Every console call is rewritten before it is printed:
 * - an Error argument becomes its name, code, Next.js digest and stack frames,
 *   never its message (SafeMessage-style errors are not used in the UI);
 * - the finished text is scrubbed of the UI's secrets (APPROVER_TOKEN,
 *   SESSION_PASSWORD), the session cookie (`pactra_session=<value>`) and any
 *   sealed iron-session value (`Fe26.2*…`), any `Bearer <token>` and passwords
 *   in connection strings. Scrubbing runs on the finished text, so it covers
 *   plain strings, objects (as printed by util.inspect) and thrown values that
 *   aren't Errors alike.
 * Direct writes to stdout/stderr are scrubbed the same way.
 */

export const REDACTED = '[Redacted]';
/** Shorter values are never matched literally, so a short dev value can't blank ordinary words. */
export const MIN_LITERAL_SECRET_LENGTH = 16;
export const UI_SECRET_ENV_VARS = ['APPROVER_TOKEN', 'SESSION_PASSWORD'] as const;

const MAX_FRAMES = 10;
const MAX_FRAME_LENGTH = 300;
const MAX_CAUSE_DEPTH = 3;
const NAME_RE = /^[A-Za-z0-9_.]{1,64}$/;
const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
// scheme://user:password@ — bounded, stops at whitespace, quotes, backslashes and '/'.
const CONNECTION_STRING_RE = /([A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/)([^\s:@/"'\\]{0,256}):([^\s@/"'\\]{1,256})@/g;
const BEARER_RE = /\b(Bearer)[ \t]{1,8}[A-Za-z0-9._~+/=:-]{1,4096}/gi;
// The session cookie's value up to the next separator, wherever the cookie appears.
const SESSION_COOKIE_RE = new RegExp(`(${SESSION_COOKIE_NAME}=)[^\\s;,"'\\\\]{1,8192}`, 'g');
// An iron-session seal: "Fe26.2*" then base64url, '*', '.', '~' (and '%' if URL-encoded).
const SEALED_RE = /Fe26\.2\*[A-Za-z0-9_~*.%-]{0,8192}/g;

let secrets: string[] = [];

export function setSecrets(values: Array<string | undefined>): void {
  const set = new Set<string>();
  for (const v of values) {
    const t = typeof v === 'string' ? v.trim() : '';
    if (t.length < MIN_LITERAL_SECRET_LENGTH) continue;
    set.add(t);
    const escaped = JSON.stringify(t).slice(1, -1);
    if (escaped !== t) set.add(escaped);
  }
  secrets = [...set].sort((a, b) => b.length - a.length);
}

export function scrub(text: string): string {
  let out = text;
  for (const s of secrets) if (out.includes(s)) out = out.split(s).join(REDACTED);
  if (out.includes('://') && out.includes('@')) out = out.replace(CONNECTION_STRING_RE, `$1$2:${REDACTED}@`);
  if (out.includes('earer') || out.includes('EARER')) out = out.replace(BEARER_RE, `$1 ${REDACTED}`);
  if (out.includes(SESSION_COOKIE_NAME)) out = out.replace(SESSION_COOKIE_RE, `$1${REDACTED}`);
  if (out.includes('Fe26.2')) out = out.replace(SEALED_RE, REDACTED);
  return out;
}

/** An error without its message: name, code, digest, stack frames, causes. */
export function describeError(err: Error, depth = 0): string {
  const e = err as Error & { code?: unknown; digest?: unknown; cause?: unknown };
  const name = NAME_RE.test(e.name) ? e.name : 'Error';
  let head = name;
  if (typeof e.code === 'string' && CODE_RE.test(e.code)) head += ` [${e.code}]`;
  if (typeof e.digest === 'string' && CODE_RE.test(e.digest)) head += ` (digest ${e.digest})`;
  head += ' (message omitted)';
  const frames = (typeof e.stack === 'string' ? e.stack.split('\n') : [])
    .map(l => l.trim())
    .filter(l => l.startsWith('at '))
    .slice(0, MAX_FRAMES)
    .map(l => `    ${l.slice(0, MAX_FRAME_LENGTH)}`);
  let out = [head, ...frames].join('\n');
  if (e.cause instanceof Error && depth < MAX_CAUSE_DEPTH) out += `\n  cause: ${describeError(e.cause, depth + 1)}`;
  return out;
}

export function formatArgs(args: unknown[]): string {
  const safe = args.map(a => (a instanceof Error ? describeError(a) : a));
  return scrub(formatWithOptions({ colors: false, depth: 4 }, ...safe));
}

type ConsoleMethod = 'log' | 'info' | 'warn' | 'error' | 'debug' | 'trace';
const METHODS: ConsoleMethod[] = ['log', 'info', 'warn', 'error', 'debug', 'trace'];

let uninstall: (() => void) | null = null;

/** Idempotent. Returns a function that restores the originals (tests). */
export function installServerConsole(env: NodeJS.ProcessEnv = process.env): () => void {
  setSecrets(UI_SECRET_ENV_VARS.map(n => env[n]));
  if (uninstall) return uninstall;

  const originals = new Map<ConsoleMethod, (...a: unknown[]) => void>();
  for (const m of METHODS) {
    const orig = console[m] as (...a: unknown[]) => void;
    originals.set(m, orig);
    // trace would print its own stack with the message: print frames only.
    console[m] = m === 'trace'
      ? (...a: unknown[]) => { originals.get('error')!.call(console, formatArgs([...a, new Error('trace')])); }
      : (...a: unknown[]) => { orig.call(console, formatArgs(a)); };
  }

  const streams = [process.stdout, process.stderr] as const;
  const writes = streams.map(s => s.write);
  streams.forEach((s, i) => {
    const w = writes[i]!;
    s.write = function (this: NodeJS.WriteStream, chunk: unknown, ...rest: unknown[]) {
      const c = typeof chunk === 'string' ? scrub(chunk)
        : chunk instanceof Uint8Array ? scrub(Buffer.from(chunk).toString('utf8'))
        : chunk;
      return (w as (...a: unknown[]) => boolean).call(this, c, ...rest);
    } as typeof s.write;
  });

  uninstall = () => {
    for (const [m, f] of originals) console[m] = f;
    streams.forEach((s, i) => { s.write = writes[i]!; });
    uninstall = null;
  };
  return uninstall;
}
