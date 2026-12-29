// @vitest-environment node
// The UI server's console guard (lib/serverConsole.ts): Error messages are
// dropped, secrets / Bearer tokens / connection-string passwords are scrubbed,
// for console calls and direct stdout/stderr writes. The built server is
// checked end to end by logs/serverLogs.logtest.ts (npm run test:logs).
import {
  installServerConsole, formatArgs, describeError, scrub, setSecrets, REDACTED, MIN_LITERAL_SECRET_LENGTH,
} from '@/lib/serverConsole';
import { sealData } from 'iron-session';
import { SESSION_COOKIE_NAME, sessionOptions } from '@/lib/session';

const TOKEN = 'approver-token-canary-0123456789abcdef';
const SESSION_PW = 'session-password-canary-0123456789abcdef';
const TEXT = 'payload-text-canary-6a4c2e0b';

afterEach(() => { setSecrets([]); });

describe('describeError / formatArgs', () => {
  it('drops the message, keeps name, code, digest and frames', () => {
    const err = Object.assign(new TypeError(`bad ${TEXT}`), { code: 'ERR_X', digest: '123456789' });
    const out = describeError(err);
    expect(out).toContain('TypeError [ERR_X] (digest 123456789) (message omitted)');
    expect(out).toContain('    at ');
    expect(out).not.toContain(TEXT);
  });

  it('follows causes without their messages', () => {
    const err = new Error(`outer ${TEXT}`, { cause: Object.assign(new Error(`inner ${TEXT}`), { code: 'ECONNREFUSED' }) });
    const out = describeError(err);
    expect(out).toContain('cause: Error [ECONNREFUSED]');
    expect(out).not.toContain(TEXT);
  });

  it('a JSON.parse error quoting its input is reduced to name and frames', () => {
    let err: unknown;
    try { JSON.parse(`{"a": ${TEXT}}`); } catch (e) { err = e; }
    expect((err as Error).message).toContain('payload-te'); // V8 quotes the input
    expect(formatArgs(['unhandledRejection: ', err])).not.toContain('payload-te');
  });

  it('formats like console and scrubs the result', () => {
    setSecrets([TOKEN]);
    expect(formatArgs(['%s=%d', 'n', 3])).toBe('n=3');
    expect(formatArgs([`token ${TOKEN}`, { auth: `Bearer ${TOKEN}` }])).not.toContain(TOKEN);
  });
});

describe('scrub', () => {
  it('replaces registered secrets, raw and JSON-escaped', () => {
    const quoted = 'secret"with\\quotes-0123456789';
    setSecrets([TOKEN, quoted]);
    expect(scrub(`a ${TOKEN} b`)).toBe(`a ${REDACTED} b`);
    expect(scrub(JSON.stringify({ v: quoted }))).toBe(`{"v":"${REDACTED}"}`);
  });

  it('replaces Bearer tokens and connection-string passwords', () => {
    expect(scrub('Authorization: Bearer abc.def')).toBe(`Authorization: Bearer ${REDACTED}`);
    expect(scrub('postgres://u:pw@db/x')).toBe(`postgres://u:${REDACTED}@db/x`);
  });

  it('a short value is never matched literally', () => {
    setSecrets(['postgres']);
    expect('postgres'.length).toBeLessThan(MIN_LITERAL_SECRET_LENGTH);
    expect(scrub('connected to postgres')).toBe('connected to postgres');
  });
});

describe('session cookie and sealed values', () => {
  let seal = '';
  beforeAll(async () => {
    seal = await sealData({ authenticated: true }, { password: 'p'.repeat(32), ttl: 3600 });
    expect(seal.startsWith('Fe26.2*')).toBe(true);
  });

  it('uses the session cookie name from lib/session', () => {
    expect(sessionOptions.cookieName).toBe(SESSION_COOKIE_NAME);
  });

  it('scrubs the cookie in a plain string, a Cookie header and a Set-Cookie header', () => {
    expect(scrub(`pactra_session=${seal}`)).toBe(`pactra_session=${REDACTED}`);
    expect(scrub(`Cookie: theme=dark; pactra_session=${seal}; other=1`)).toBe(`Cookie: theme=dark; pactra_session=${REDACTED}; other=1`);
    expect(scrub(`set-cookie: pactra_session=${seal}; Path=/; HttpOnly`)).toBe(`set-cookie: pactra_session=${REDACTED}; Path=/; HttpOnly`);
    // Whatever the value looks like.
    expect(scrub('pactra_session=not-a-seal-but-still-the-cookie')).toBe(`pactra_session=${REDACTED}`);
  });

  it('scrubs a sealed value on its own, raw or URL-encoded', () => {
    expect(scrub(`sealed: ${seal} end`)).toBe(`sealed: ${REDACTED} end`);
    expect(scrub(encodeURIComponent(seal))).not.toContain(seal.slice(7, 40));
  });

  it('scrubs cookies and seals inside objects, arrays and nested values', () => {
    const out = formatArgs([{ headers: { cookie: `pactra_session=${seal}` }, list: [seal], deep: { a: { b: { s: seal } } } }]);
    expect(out).not.toContain(seal);
    expect(out).toContain(`pactra_session=${REDACTED}`);
  });

  it('scrubs thrown values that are not Errors', () => {
    expect(formatArgs(['uncaughtException: ', `pactra_session=${seal}`])).not.toContain(seal);
    expect(formatArgs(['unhandledRejection: ', { cookie: `pactra_session=${seal}`, seal }])).not.toContain(seal);
    expect(formatArgs(['unhandledRejection: ', [seal]])).not.toContain(seal);
  });

  it('scrubs a seal inside an Error cause chain and in stream writes', () => {
    const err = new Error('outer', { cause: `pactra_session=${seal}` });
    expect(formatArgs([err])).not.toContain(seal);
    const out: string[] = [];
    const orig = process.stdout.write;
    process.stdout.write = ((c: unknown) => { out.push(String(c)); return true; }) as typeof process.stdout.write;
    const uninstall = installServerConsole({} as unknown as NodeJS.ProcessEnv);
    try {
      process.stdout.write(`raw ${seal}\n`);
      console.log({ cookie: `pactra_session=${seal}` });
    } finally {
      uninstall();
      process.stdout.write = orig;
    }
    expect(out.join('')).not.toContain(seal);
  });

  it('leaves text that only mentions the cookie name alone', () => {
    expect(scrub('no pactra_session cookie')).toBe('no pactra_session cookie');
  });
});

describe('installServerConsole', () => {
  it('rewrites console calls and stream writes; uninstall restores them', () => {
    const written: string[] = [];
    const origOut = process.stdout.write;
    const origErr = process.stderr.write;
    const capture = ((chunk: unknown) => { written.push(String(chunk)); return true; }) as typeof process.stdout.write;
    process.stdout.write = capture;
    process.stderr.write = capture;
    const origError = console.error;
    const seen: unknown[][] = [];
    console.error = (...a: unknown[]) => { seen.push(a); };
    let uninstall: (() => void) | undefined;
    try {
      uninstall = installServerConsole({ APPROVER_TOKEN: TOKEN, SESSION_PASSWORD: SESSION_PW } as unknown as NodeJS.ProcessEnv);
      expect(installServerConsole({} as unknown as NodeJS.ProcessEnv)).toBe(uninstall); // idempotent
      setSecrets([TOKEN, SESSION_PW]);
      console.error('uncaughtException: ', new Error(`boom ${TEXT} ${TOKEN}`));
      process.stderr.write(`direct ${SESSION_PW}\n`);
      process.stdout.write(Buffer.from(`buffer Bearer ${TOKEN}\n`));
    } finally {
      uninstall?.();
      process.stdout.write = origOut;
      process.stderr.write = origErr;
      console.error = origError;
    }
    expect(seen).toHaveLength(1);
    expect(seen[0]).toHaveLength(1);
    const line = String(seen[0]![0]);
    expect(line).toContain('uncaughtException:');
    expect(line).toContain('Error (message omitted)');
    expect(line).not.toContain(TEXT);
    expect(line).not.toContain(TOKEN);
    expect(written.join('')).not.toContain(SESSION_PW);
    expect(written.join('')).not.toContain(TOKEN);
    expect(written.join('')).toContain(REDACTED);
  });
});
