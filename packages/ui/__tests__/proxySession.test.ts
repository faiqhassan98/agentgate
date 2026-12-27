// @vitest-environment node
// Proxy and session round (S1–S5): session lifetime, no-store everywhere,
// safe reading of gateway answers, id and body checks, origin on sign-in/out,
// and the gateway's own 401 kept apart from the end of the UI session.
import { readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { NextRequest, type NextResponse } from 'next/server';
import { sealData, unsealData } from 'iron-session';

const cookieState = vi.hoisted(() => ({ value: undefined as string | undefined, set: [] as Array<[string, string, Record<string, unknown>]> }));
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (name: string) => (cookieState.value === undefined ? undefined : { name, value: cookieState.value }),
    set: (name: string, value: string, options: Record<string, unknown>) => { cookieState.set.push([name, value, options]); },
    delete: vi.fn(),
  }),
}));
vi.mock('@/lib/gateway', () => ({ gatewayFetch: vi.fn() }));

import { gatewayFetch } from '@/lib/gateway';
import { sessionOptions, SESSION_TTL_SECONDS } from '@/lib/session';
import { requireSession } from '@/lib/requireSession';
import { clearLoginBucket, checkLoginRateLimit, SHARED_LOGIN_BUCKET } from '@/lib/loginBucket';
import { middleware } from '@/middleware';
import * as runs from '@/app/api/runs/route';
import * as audit from '@/app/api/audit/route';
import * as chainStatus from '@/app/api/audit/chain-status/route';
import * as catalog from '@/app/api/catalog/route';
import * as circuitBreakers from '@/app/api/circuit-breakers/route';
import * as detail from '@/app/api/approval/[id]/detail/route';
import * as approve from '@/app/api/approval/[id]/approve/route';
import * as reject from '@/app/api/approval/[id]/reject/route';
import * as systemStatus from '@/app/api/system/status/route';
import * as receiptKeys from '@/app/api/receipt-keys/route';
import * as evidence from '@/app/api/actions/[id]/evidence/route';
import * as receipt from '@/app/api/approval/[id]/receipt/route';
import * as login from '@/app/api/auth/login/route';
import * as logout from '@/app/api/auth/logout/route';

const APP_URL = 'http://localhost:3001';
const ID = '6f1c2b0e-3d4a-4f5b-9c8d-7e6f5a4b3c2d';
const TOKEN = 'throwaway-approver-token';
const BYPASS = { 'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware' };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const html = (status: number) => new Response('<html>bad gateway</html>', { status, headers: { 'content-type': 'text/html' } });
const params = (id = ID) => ({ params: Promise.resolve({ id }) });

const get = (path: string) => new NextRequest(`${APP_URL}${path}`, { headers: BYPASS });
function post(path: string, body: string | undefined, headers: Record<string, string> = { Origin: APP_URL }) {
  return new NextRequest(`${APP_URL}${path}`, {
    method: 'POST', headers: { ...BYPASS, 'Content-Type': 'application/json', ...headers }, body,
  });
}

type Call = () => Promise<NextResponse>;
// Every protected route, keyed by file (the coverage test keeps this complete).
const ROUTES: Record<string, Call> = {
  'runs/route.ts':                  () => runs.GET(get('/api/runs?state=pending_approval')),
  'audit/route.ts':                 () => audit.GET(get('/api/audit')),
  'audit/chain-status/route.ts':    () => chainStatus.GET(),
  'catalog/route.ts':               () => catalog.GET(),
  'circuit-breakers/route.ts':      () => circuitBreakers.GET(),
  'approval/[id]/detail/route.ts':  () => detail.GET(get(`/api/approval/${ID}/detail`), params()),
  'approval/[id]/approve/route.ts': () => approve.POST(post(`/api/approval/${ID}/approve`, JSON.stringify({ binding_hash: 'a'.repeat(64) })), params()),
  'approval/[id]/reject/route.ts':  () => reject.POST(post(`/api/approval/${ID}/reject`, '{}'), params()),
  'system/status/route.ts':         () => systemStatus.GET(),
  'receipt-keys/route.ts':          () => receiptKeys.GET(),
  'actions/[id]/evidence/route.ts': () => evidence.POST(post(`/api/actions/${ID}/evidence`, undefined), params()),
  'approval/[id]/receipt/route.ts': () => receipt.GET(get(`/api/approval/${ID}/receipt`), params()),
};
// system/status reports /health and /ready side by side, so it doesn't pass gateway answers through.
const PASS_THROUGH = Object.keys(ROUTES).filter(f => f !== 'system/status/route.ts');

async function signedIn() {
  cookieState.value = await sealData({ authenticated: true }, { password: sessionOptions.password, ttl: sessionOptions.ttl });
}

beforeAll(() => {
  process.env.NEXT_PUBLIC_APP_URL = APP_URL;
  process.env.APPROVER_TOKEN = TOKEN;
});
beforeEach(async () => {
  cookieState.set.length = 0;
  await signedIn();
  vi.mocked(gatewayFetch).mockReset();
  clearLoginBucket(SHARED_LOGIN_BUCKET);
});
afterEach(() => { vi.useRealTimers(); });

// ── S1: session lifetime ─────────────────────────────────────────────────────

describe('S1 session lifetime: 8 hours, enforced on the seal', () => {
  it('ttl is 8 hours and the cookie options set no maxAge of their own', () => {
    expect(SESSION_TTL_SECONDS).toBe(8 * 3600);
    expect(sessionOptions.ttl).toBe(8 * 3600);
    expect(sessionOptions.cookieOptions).not.toHaveProperty('maxAge');
  });

  it('sign-in sets a cookie that expires with the seal (8 h less iron-session’s 60 s skew)', async () => {
    cookieState.value = undefined;
    const res = await login.POST(post('/api/auth/login', JSON.stringify({ token: TOKEN })));
    expect(res.status).toBe(200);
    const [name, , options] = cookieState.set.at(-1)!;
    expect(name).toBe('pactra_session');
    expect(options.maxAge).toBe(8 * 3600 - 60);
    expect(options).toMatchObject({ httpOnly: true, sameSite: 'strict' });
  });

  it('the server accepts a seal just under 8 hours old and rejects one just over, even if the cookie was copied', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const t0 = new Date('2026-12-27T08:00:00Z').getTime();
    vi.setSystemTime(t0);
    await signedIn();
    vi.setSystemTime(t0 + 8 * 3600_000 - 120_000);
    expect(await requireSession()).toBeNull();
    vi.setSystemTime(t0 + 8 * 3600_000 + 120_000);
    const denied = await requireSession();
    expect(denied?.status).toBe(401);
    expect(await denied!.json()).toEqual({ error: 'UNAUTHENTICATED' });
    expect(denied!.headers.get('cache-control')).toBe('no-store');
  });

  it('why SESSION_PASSWORD must be rotated once: a seal made with the old 14-day ttl outlives 8 h under the same password', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const t0 = new Date('2026-12-27T08:00:00Z').getTime();
    vi.setSystemTime(t0);
    const old = await sealData({ authenticated: true }, { password: sessionOptions.password, ttl: 14 * 24 * 3600 });
    vi.setSystemTime(t0 + 9 * 3600_000);
    expect(await unsealData(old, { password: sessionOptions.password, ttl: sessionOptions.ttl })).toEqual({ authenticated: true });
    // A new password rejects it.
    expect(await unsealData(old, { password: 'a-new-password-for-this-test-only-xxxxxxxx', ttl: sessionOptions.ttl })).toEqual({});
  });
});

// ── S3: no-store everywhere, safe body reading ───────────────────────────────

it('every app/api route outside /api/auth is covered here', () => {
  const apiDir = join(__dirname, '..', 'app', 'api');
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (name === 'route.ts') found.push(relative(apiDir, p).split('\\').join('/'));
    }
  };
  walk(apiDir);
  expect(found.filter(f => !f.startsWith('auth/')).sort()).toEqual(Object.keys(ROUTES).sort());
});

describe.each(Object.entries(ROUTES))('S3 %s', (file, call) => {
  it('no session → 401 UNAUTHENTICATED, no-store', async () => {
    cookieState.value = undefined;
    const res = await call();
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'UNAUTHENTICATED' });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('gateway answers → no-store', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async () => json(200, { ok: true }));
    const res = await call();
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it.each([400, 404, 409])('gateway %i → passed on with no-store', async (status) => {
    vi.mocked(gatewayFetch).mockImplementation(async () => json(status, { error: 'SOME_CODE' }));
    const res = await call();
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('gateway unreachable → 502 with the proxy code, no-store', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async () => json(502, { error: 'GATEWAY_UNREACHABLE' }));
    const res = await call();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_UNREACHABLE' });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  if (!PASS_THROUGH.includes(file)) return;

  it('a gateway answer that is not JSON → 502 GATEWAY_BAD_RESPONSE, nothing passed on', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async () => html(500));
    const res = await call();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_BAD_RESPONSE' });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('the gateway’s own 401 (UI token refused) → 502 GATEWAY_AUTH_FAILED, never a 401 the browser could read as its session ending', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async () => json(401, { error: 'Unauthorized' }));
    const res = await call();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_AUTH_FAILED' });
  });

  it.each([
    ['connection dropped while reading the body', new TypeError('terminated'), 'GATEWAY_CONNECTION_LOST'],
    ['timed out while reading the body', new DOMException('signal timed out', 'TimeoutError'), 'GATEWAY_TIMEOUT'],
  ])('%s → 502 %s, no unhandled throw', async (_what, err, code) => {
    vi.mocked(gatewayFetch).mockImplementation(async () => new Response(new ReadableStream({
      start(c) { c.enqueue(new TextEncoder().encode('{"runs":[')); c.error(err); },
    }), { status: 200, headers: { 'content-type': 'application/json' } }));
    const res = await call();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: code });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });
});

// ── S2/S4: approve, reject, detail check id and body before calling the gateway ─

describe.each([
  ['approve', (id: string, body?: string) => approve.POST(post(`/api/approval/${id}/approve`, body ?? '{"binding_hash":"x"}'), params(id))],
  ['reject', (id: string, body?: string) => reject.POST(post(`/api/approval/${id}/reject`, body ?? '{}'), params(id))],
  ['detail', (id: string) => detail.GET(get(`/api/approval/${encodeURIComponent(id)}/detail`), params(id))],
] as const)('S4 %s', (_name, call) => {
  // Next hands the route the decoded segment, so %2E%2E arrives as "..".
  it.each(['..', '.', 'not-a-uuid', `${ID}/../x`, `${ID}x`, ''])('id %j → 400 INVALID_ID and the gateway is never called', async (id) => {
    const res = await call(id);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'INVALID_ID' });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(gatewayFetch).not.toHaveBeenCalled();
  });
});

describe.each([
  ['approve', (body: string) => approve.POST(post(`/api/approval/${ID}/approve`, body), params())],
  ['reject', (body: string) => reject.POST(post(`/api/approval/${ID}/reject`, body), params())],
] as const)('S2 %s request body', (_name, call) => {
  it.each(['not json', '', '[1,2]', 'null', '"text"'])('%j → 400 INVALID_BODY, gateway never called', async (body) => {
    const res = await call(body);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'INVALID_BODY' });
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it('forwards the JSON body unchanged', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(json(200, { ok: true }));
    await call('{"binding_hash":"abc","rejection_note":"n"}');
    expect(JSON.parse(String(vi.mocked(gatewayFetch).mock.calls[0]![1]!.body))).toEqual({ binding_hash: 'abc', rejection_note: 'n' });
  });

  it('origin is checked after the session and before anything else', async () => {
    const res = await (_name === 'approve' ? approve : reject).POST(
      post(`/api/approval/${ID}/${_name}`, 'not json', { Origin: 'https://evil.example' }), params());
    expect(res.status).toBe(403);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(gatewayFetch).not.toHaveBeenCalled();
  });
});

// ── S5: origin on sign-in and sign-out ───────────────────────────────────────

describe('S5 sign-in and sign-out', () => {
  const bad = [
    ['another origin', { Origin: 'https://evil.example' }],
    ['a null origin', { Origin: 'null' }],
    ['no Origin or Referer', {}],
    ['a cross-site Referer only', { Referer: 'https://evil.example/page' }],
  ] as const;

  it.each(bad)('logout with %s → 403, session untouched', async (_what, headers) => {
    const res = await logout.POST(post('/api/auth/logout', undefined, { ...headers }));
    expect(res.status).toBe(403);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(cookieState.set).toEqual([]);
  });

  it('logout from the app → 200, cookie cleared, no-store', async () => {
    const res = await logout.POST(post('/api/auth/logout', undefined));
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(cookieState.set.at(-1)![2].maxAge).toBe(0);
  });

  it.each(bad)('login with %s → 403 even with the right token; no cookie, and it doesn’t count against the rate limit', async (_what, headers) => {
    for (let i = 0; i < 12; i++) {
      const res = await login.POST(post('/api/auth/login', JSON.stringify({ token: 'wrong' }), { ...headers }));
      expect(res.status).toBe(403);
    }
    const res = await login.POST(post('/api/auth/login', JSON.stringify({ token: TOKEN }), { ...headers }));
    expect(res.status).toBe(403);
    expect(cookieState.set).toEqual([]);
    expect(checkLoginRateLimit(SHARED_LOGIN_BUCKET).limited).toBe(false);
  });

  it.each(['not json', '', '[]', '{"token":123}'])('login body %j → 400 INVALID_BODY, no-store', async (body) => {
    const res = await login.POST(post('/api/auth/login', body));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: 'INVALID_BODY' });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('wrong token → 401 INVALID_TOKEN (not UNAUTHENTICATED), no-store; right token → 200', async () => {
    const wrong = await login.POST(post('/api/auth/login', JSON.stringify({ token: 'nope' })));
    expect(wrong.status).toBe(401);
    expect(await wrong.json()).toEqual({ error: 'INVALID_TOKEN' });
    expect(wrong.headers.get('cache-control')).toBe('no-store');
    const right = await login.POST(post('/api/auth/login', JSON.stringify({ token: TOKEN })));
    expect(right.status).toBe(200);
    expect(right.headers.get('cache-control')).toBe('no-store');
  });

  it('rate limited → 429 with Retry-After and no-store', async () => {
    for (let i = 0; i < 10; i++) await login.POST(post('/api/auth/login', JSON.stringify({ token: 'nope' })));
    const res = await login.POST(post('/api/auth/login', JSON.stringify({ token: 'nope' })));
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toMatch(/^\d+$/);
    expect(res.headers.get('cache-control')).toBe('no-store');
  });
});

// ── Middleware: 401 no-store, and next= only for allowed pages ───────────────

describe('middleware without a session', () => {
  beforeEach(() => { cookieState.value = undefined; });

  it('API → 401 UNAUTHENTICATED with no-store', async () => {
    const res = await middleware(new NextRequest(`${APP_URL}/api/runs`));
    expect(res.status).toBe(401);
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it.each([
    ['/history', '?next=%2Fhistory'],
    ['/audit', '?next=%2Faudit'],
    ['/system', '?next=%2Fsystem'],
    ['/', ''],
    ['/history/x', ''],
    ['/unknown', ''],
  ])('page %s → /login%s', async (path, search) => {
    const res = await middleware(new NextRequest(`${APP_URL}${path}`));
    const loc = new URL(res.headers.get('location')!);
    expect(loc.pathname).toBe('/login');
    expect(loc.search).toBe(search);
  });

  it('a page’s own query string is not carried into next', async () => {
    const res = await middleware(new NextRequest(`${APP_URL}/audit?next=//evil.example&event_type=x`));
    expect(new URL(res.headers.get('location')!).search).toBe('?next=%2Faudit');
  });
});
