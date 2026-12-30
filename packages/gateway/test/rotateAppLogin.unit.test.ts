/**
 * rotate-app-login (src/cli/rotate-app-login.ts): the parts that need no database.
 * The database side is in rotateAppLogin.integration.test.ts and, black-box,
 * in appRoleAttacks.integration.test.ts.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import {
  APP_ROLE, PASSWORD_MAX, PASSWORD_MIN, newPassword, parseRotateArgs, passwordProblem, scramVerifier,
} from '../src/cli/rotate-app-login';
import { CLEANUP_SESSION_OPTIONS } from '../src/db/roleSettings';

const GOOD = 'rotate-unit-password-not-a-secret';

describe('scramVerifier', () => {
  // RFC 7677 §3: user "user", password "pencil", this salt, 4096 iterations, and the exchange below.
  const salt = Buffer.from('W22ZaJ0SNY7soEsUEjb6gQ==', 'base64');
  const authMessage =
    'n=user,r=rOprNGfwEbeRWgbNEkqO,' +
    'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,' +
    'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0';
  const clientProof = Buffer.from('dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=', 'base64');
  const serverSignature = Buffer.from('6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=', 'base64');

  function parts(v: string): { iterations: number; salt: string; storedKey: Buffer; serverKey: Buffer } {
    const m = /^SCRAM-SHA-256\$(\d{1,7}):([A-Za-z0-9+/=]{1,64})\$([A-Za-z0-9+/=]{44}):([A-Za-z0-9+/=]{44})$/.exec(v);
    if (!m) throw new Error(`not a verifier: ${v}`);
    return { iterations: Number(m[1]), salt: m[2]!, storedKey: Buffer.from(m[3]!, 'base64'), serverKey: Buffer.from(m[4]!, 'base64') };
  }

  it('matches the RFC 7677 test vector (server signature and client proof)', () => {
    const v = parts(scramVerifier('pencil', salt, 4096));
    expect(v.iterations).toBe(4096);
    expect(v.salt).toBe('W22ZaJ0SNY7soEsUEjb6gQ==');
    expect(createHmac('sha256', v.serverKey).update(authMessage).digest().equals(serverSignature)).toBe(true);
    // ClientKey = ClientProof XOR HMAC(StoredKey, AuthMessage); StoredKey = H(ClientKey).
    const clientSignature = createHmac('sha256', v.storedKey).update(authMessage).digest();
    const clientKey = Buffer.from(clientProof.map((b, i) => b ^ clientSignature[i]!));
    expect(timingSafeEqual(createHash('sha256').update(clientKey).digest(), v.storedKey)).toBe(true);
  });

  it('uses a fresh 16-byte salt and 4096 iterations by default, and never contains the password', () => {
    const a = scramVerifier(GOOD);
    const b = scramVerifier(GOOD);
    expect(a).not.toBe(b);
    expect(parts(a).iterations).toBe(4096);
    expect(Buffer.from(parts(a).salt, 'base64')).toHaveLength(16);
    expect(a).not.toContain(GOOD);
  });
});

describe('parseRotateArgs', () => {
  it.each([
    [[], { passwordStdin: false }],
    [['--password-stdin'], { passwordStdin: true }],
  ])('%j', (args, expected) => expect(parseRotateArgs(args)).toEqual(expected));

  it.each([[['--password', 'x']], [['--force']], [['extra']]])('refuses %j (a password is never an argument)', args => {
    expect(parseRotateArgs(args)).toEqual({ error: expect.stringMatching(/unknown argument/) });
  });
});

describe('passwordProblem', () => {
  it.each([
    ['too short', 'a'.repeat(PASSWORD_MIN - 1), /at least/],
    ['too long', 'a'.repeat(PASSWORD_MAX + 1), /at most/],
    ['a space', `${GOOD} x`, /printable ASCII/],
    ['non-ASCII', `${GOOD}é`, /printable ASCII/],
    ['a control character', `${GOOD}\u0007`, /printable ASCII/],
  ])('%s: refused', (_n, pw, msg) => expect(passwordProblem(pw)).toMatch(msg));

  it.each([['the minimum length', 'a'.repeat(PASSWORD_MIN)], ['symbols', `${GOOD}!@#$%^&*()'"\\`]])('%s: accepted', (_n, pw) => {
    expect(passwordProblem(pw)).toBeNull();
  });
});

describe('newPassword', () => {
  const url = (user: string, pw: string) => `postgres://${user}:${encodeURIComponent(pw)}@db:5432/agentgate`;

  it('takes the password from DATABASE_URL (decoded)', () => {
    const pw = `${GOOD}/:@%`;
    expect(newPassword({ passwordStdin: false }, { DATABASE_URL: url(APP_ROLE, pw) }, null)).toEqual({ password: pw });
  });

  it('takes it from stdin with --password-stdin (one trailing newline dropped)', () => {
    expect(newPassword({ passwordStdin: true }, {}, `${GOOD}\n`)).toEqual({ password: GOOD });
    expect(newPassword({ passwordStdin: true }, {}, `${GOOD}\r\n`)).toEqual({ password: GOOD });
    expect(newPassword({ passwordStdin: true }, {}, null)).toEqual({ error: expect.stringMatching(/nothing on stdin/) });
  });

  it.each([
    ['no DATABASE_URL and no --password-stdin', { passwordStdin: false }, {}, /DATABASE_URL is not set/],
    ['DATABASE_URL for another login', { passwordStdin: false }, { DATABASE_URL: url('postgres', GOOD) }, /must use the agentgate_app login/],
    ['DATABASE_URL for another login, even with --password-stdin', { passwordStdin: true }, { DATABASE_URL: url('postgres', GOOD) }, /must use the agentgate_app login/],
    ['DATABASE_URL without a password', { passwordStdin: false }, { DATABASE_URL: `postgres://${APP_ROLE}@db/agentgate` }, /has no password/],
    ['DATABASE_URL not a URL', { passwordStdin: false }, { DATABASE_URL: 'not a url' }, /not a valid URL/],
    ['a weak password', { passwordStdin: false }, { DATABASE_URL: url(APP_ROLE, 'short') }, /at least/],
  ])('%s: refused, and the error never quotes the password', (_n, args, env, msg) => {
    const r = newPassword(args, env as NodeJS.ProcessEnv, GOOD);
    expect(r).toEqual({ error: expect.stringMatching(msg) });
    expect(JSON.stringify(r)).not.toContain('short');
  });
});

describe('the gateway\'s own clean-up session overrides the defaults that act before any query', () => {
  it.each(['idle_session_timeout=0', 'local_preload_libraries= ', 'exit_on_error=off', 'statement_timeout=30s', 'role=none'])('%s', opt => {
    expect(`${CLEANUP_SESSION_OPTIONS} `).toContain(`-c ${opt.trimEnd()} `);
  });
});
