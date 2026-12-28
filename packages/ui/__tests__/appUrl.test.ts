import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NextRequest } from 'next/server';
import { appOrigin, AppUrlError } from '@/lib/appUrl';
import { checkOrigin, refuseCrossOrigin } from '@/lib/checkOrigin';
import { POST as login } from '@/app/api/auth/login/route';
import { POST as logout } from '@/app/api/auth/logout/route';
import { checkLoginRateLimit } from '@/lib/loginBucket';

const env = process.env as Record<string, string | undefined>;
const saved = { APP_URL: env.APP_URL, NEXT_PUBLIC_APP_URL: env.NEXT_PUBLIC_APP_URL };

function setUrls(app: string | undefined, legacy: string | undefined) {
  if (app === undefined) delete env.APP_URL; else env.APP_URL = app;
  if (legacy === undefined) delete env.NEXT_PUBLIC_APP_URL; else env.NEXT_PUBLIC_APP_URL = legacy;
}

function req(headers: Record<string, string>): NextRequest {
  return { headers: { get: (n: string) => headers[n.toLowerCase()] ?? null } } as unknown as NextRequest;
}

afterEach(() => setUrls(saved.APP_URL, saved.NEXT_PUBLIC_APP_URL));

describe('appOrigin: which setting', () => {
  it('APP_URL wins over NEXT_PUBLIC_APP_URL', () => {
    expect(appOrigin({ APP_URL: 'http://localhost:3001', NEXT_PUBLIC_APP_URL: 'http://old.invalid' })).toBe('http://localhost:3001');
  });

  it('the old name alone still works', () => {
    expect(appOrigin({ NEXT_PUBLIC_APP_URL: 'https://approvals.example.com' })).toBe('https://approvals.example.com');
  });

  it('a blank APP_URL falls back to the old name', () => {
    expect(appOrigin({ APP_URL: '  ', NEXT_PUBLIC_APP_URL: 'http://localhost:3001' })).toBe('http://localhost:3001');
  });

  it('neither set: APP_URL_NOT_SET with how to fix it', () => {
    let err: unknown;
    try { appOrigin({}); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(AppUrlError);
    expect((err as AppUrlError).code).toBe('APP_URL_NOT_SET');
    expect((err as AppUrlError).message).toBe(
      'APP_URL is not set. Set it to the address you open the UI at, e.g. http://localhost:3001',
    );
  });

  it('reads process.env at call time (not a build-time copy)', () => {
    setUrls('http://first.test:1', undefined);
    expect(appOrigin()).toBe('http://first.test:1');
    setUrls('http://second.test:2', undefined);
    expect(appOrigin()).toBe('http://second.test:2');
  });
});

describe('appOrigin: normalised origin', () => {
  it.each([
    ['http://localhost:3001/', 'http://localhost:3001'],
    ['http://LOCALHOST:3001', 'http://localhost:3001'],
    ['HTTPS://Approvals.Example.COM/', 'https://approvals.example.com'],
    ['https://approvals.example.com:443', 'https://approvals.example.com'],
    ['http://localhost:80', 'http://localhost'],
    ['  http://localhost:3001  ', 'http://localhost:3001'],
    ['http://[::1]:3001', 'http://[::1]:3001'],
  ])('%j → %s', (value, origin) => {
    expect(appOrigin({ APP_URL: value })).toBe(origin);
  });
});

describe('appOrigin: refused values', () => {
  it.each([
    ['a path', 'http://localhost:3001/ui', /must not contain a path/],
    ['a path with trailing slash', 'http://localhost:3001/ui/', /must not contain a path/],
    ['a query', 'http://localhost:3001/?next=/queue', /query or fragment/],
    ['an empty query', 'http://localhost:3001?', /query or fragment/],
    ['a fragment', 'http://localhost:3001/#x', /query or fragment/],
    ['a user name', 'http://admin@localhost:3001', /user name or password/],
    ['a password', 'http://admin:hunter2@localhost:3001', /user name or password/],
    ['ftp', 'ftp://localhost:3001', /http:\/\/ or https:\/\//],
    ['javascript', 'javascript:alert(1)', /http:\/\/ or https:\/\//],
    ['file', 'file:///etc/passwd', /http:\/\/ or https:\/\//],
    ['no scheme', 'pactra-host:4321', /http:\/\/ or https:\/\/|not a valid address/],
    ['not a URL', 'not a url', /not a valid address/],
  ])('%s', (_label, value, msg) => {
    let err: unknown;
    try { appOrigin({ APP_URL: value }); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(AppUrlError);
    expect((err as AppUrlError).code).toBe('APP_URL_INVALID');
    expect((err as AppUrlError).message).toMatch(msg);
    expect((err as AppUrlError).message).toMatch(/^APP_URL .*e\.g\. http:\/\/localhost:3001$/);
    // The value itself (it might hold a password) never appears in the message.
    expect((err as AppUrlError).message).not.toContain(value.trim());
  });

  it('names the old variable when that is the one in use', () => {
    expect(() => appOrigin({ NEXT_PUBLIC_APP_URL: 'http://localhost:3001/ui' })).toThrow(/^NEXT_PUBLIC_APP_URL must not contain a path/);
  });
});

describe('checkOrigin with APP_URL', () => {
  it('matches the normalised setting (trailing slash, capitals)', () => {
    setUrls('http://LocalHost:3001/', undefined);
    expect(checkOrigin(req({ origin: 'http://localhost:3001' }))).toBe(true);
    expect(checkOrigin(req({ referer: 'http://localhost:3001/queue?x=1' }))).toBe(true);
  });

  it('uses APP_URL, not the old name, when both are set', () => {
    setUrls('http://localhost:3001', 'http://old.invalid');
    expect(checkOrigin(req({ origin: 'http://localhost:3001' }))).toBe(true);
    expect(checkOrigin(req({ origin: 'http://old.invalid' }))).toBe(false);
  });

  it.each([
    ['another port', { origin: 'http://localhost:3002' }],
    ['https vs http', { origin: 'https://localhost:3001' }],
    ['suffix attack', { origin: 'http://localhost:3001.evil.com' }],
    ['Origin header not exactly serialised', { origin: 'http://localhost:3001/' }],
    ['Origin "null"', { origin: 'null' }],
    ['Origin wins over a matching Referer', { origin: 'http://evil.test', referer: 'http://localhost:3001/queue' }],
    ['Referer on another host', { referer: 'http://evil.test/http://localhost:3001' }],
    ['no headers', {}],
  ])('still refuses: %s', (_l, headers) => {
    setUrls('http://localhost:3001/', undefined);
    expect(checkOrigin(req(headers))).toBe(false);
  });

  it('refuses everything when neither setting is set', () => {
    setUrls(undefined, undefined);
    expect(checkOrigin(req({ origin: 'http://localhost:3001' }))).toBe(false);
    expect(checkOrigin(req({ origin: '' }))).toBe(false);
  });

  it('refuses everything when the setting is invalid', () => {
    setUrls('http://localhost:3001/ui', undefined);
    expect(checkOrigin(req({ origin: 'http://localhost:3001' }))).toBe(false);
  });
});

describe('refuseCrossOrigin and the sign-in / sign-out routes', () => {
  it('null for a matching Origin', () => {
    setUrls('http://localhost:3001', undefined);
    expect(refuseCrossOrigin(req({ origin: 'http://localhost:3001' }))).toBeNull();
  });

  it('403 FORBIDDEN for a mismatch', async () => {
    setUrls('http://localhost:3001', undefined);
    const res = refuseCrossOrigin(req({ origin: 'http://evil.test' }))!;
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'FORBIDDEN' });
  });

  it.each([
    ['unset', undefined, 'APP_URL_NOT_SET'],
    ['invalid', 'http://localhost:3001/ui', 'APP_URL_INVALID'],
  ])('APP_URL %s: login and logout answer 500 %s and never sign anyone in or out', async (_l, value, code) => {
    setUrls(value, undefined);
    const headers = { origin: 'http://localhost:3001', 'content-type': 'application/json' };
    const before = checkLoginRateLimit('unknown');
    const resIn = await login({ ...req(headers), json: async () => ({ token: 'x' }) } as unknown as NextRequest);
    expect(resIn.status).toBe(500);
    expect(await resIn.json()).toEqual({ error: code });
    expect(resIn.headers.get('set-cookie')).toBeNull();
    // Not counted as a wrong token.
    expect(checkLoginRateLimit('unknown')).toEqual(before);
    const resOut = await logout(req(headers));
    expect(resOut.status).toBe(500);
    expect(await resOut.json()).toEqual({ error: code });
    expect(resOut.headers.get('set-cookie')).toBeNull();
  });
});

describe('the server code never reads NEXT_PUBLIC_APP_URL by its literal name', () => {
  // Next.js would replace process.env.NEXT_PUBLIC_APP_URL with its build-time value.
  it.each(['lib/appUrl.ts', 'lib/checkOrigin.ts', 'instrumentation.ts'])('%s', (file) => {
    const src = readFileSync(join(__dirname, '..', file), 'utf8');
    expect(src).not.toMatch(/process\.env(\.NEXT_PUBLIC_APP_URL|\[['"`]NEXT_PUBLIC_APP_URL)/);
  });
});
