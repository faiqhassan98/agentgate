// @vitest-environment node
// Node env on purpose: browser-like environments can drop Cookie/Origin headers.
import { readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { NextRequest, type NextResponse } from 'next/server';
import { sealData } from 'iron-session';

const cookieState = vi.hoisted(() => ({ value: undefined as string | undefined }));

vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (name: string) => (cookieState.value === undefined ? undefined : { name, value: cookieState.value }),
    set: vi.fn(),
    delete: vi.fn(),
  }),
}));

vi.mock('@/lib/gateway', () => ({
  gatewayFetch: vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 })),
}));

import { gatewayFetch } from '@/lib/gateway';
import { sessionOptions } from '@/lib/session';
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

const APP_URL = 'http://localhost:3001';
const ID = '00000000-0000-4000-8000-000000000000';
const BYPASS = { 'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware' };

type Call = () => Promise<NextResponse>;

function get(path: string): NextRequest {
  return new NextRequest(`${APP_URL}${path}`, { headers: BYPASS });
}
function post(path: string, body: unknown): NextRequest {
  return new NextRequest(`${APP_URL}${path}`, {
    method: 'POST',
    headers: { ...BYPASS, Origin: APP_URL, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}
const params = { params: Promise.resolve({ id: ID }) };

// Keyed by route file relative to app/api; the coverage test below keeps this complete.
const ROUTES: Record<string, Call> = {
  'runs/route.ts':                  () => runs.GET(get('/api/runs')),
  'audit/route.ts':                 () => audit.GET(get('/api/audit')),
  'audit/chain-status/route.ts':    () => chainStatus.GET(),
  'catalog/route.ts':               () => catalog.GET(),
  'circuit-breakers/route.ts':      () => circuitBreakers.GET(),
  'approval/[id]/detail/route.ts':  () => detail.GET(get(`/api/approval/${ID}/detail`), params),
  'approval/[id]/approve/route.ts': () => approve.POST(post(`/api/approval/${ID}/approve`, { binding_hash: 'a'.repeat(64) }), params),
  'approval/[id]/reject/route.ts':  () => reject.POST(post(`/api/approval/${ID}/reject`, {}), params),
  'system/status/route.ts':         () => systemStatus.GET(),
  'receipt-keys/route.ts':          () => receiptKeys.GET(),
  'actions/[id]/evidence/route.ts': () => evidence.POST(post(`/api/actions/${ID}/evidence`, {}), params),
  'approval/[id]/receipt/route.ts': () => receipt.GET(get(`/api/approval/${ID}/receipt`), params),
};

// Gateway calls a route makes when allowed (default 1). system/status checks /health and /ready.
const GATEWAY_CALLS: Record<string, number> = { 'system/status/route.ts': 2 };

beforeAll(() => {
  process.env.NEXT_PUBLIC_APP_URL = APP_URL;
});

beforeEach(() => {
  cookieState.value = undefined;
  vi.mocked(gatewayFetch).mockClear();
});

describe.each(Object.entries(ROUTES))('%s', (file, call) => {
  it('no session cookie → 401 and gateway never called', async () => {
    const res = await call();
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'UNAUTHENTICATED' });
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it('tampered session cookie → 401 and gateway never called', async () => {
    cookieState.value = 'Fe26.2*1*not-a-real-seal*garbage';
    const res = await call();
    expect(res.status).toBe(401);
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it('valid session cookie → reaches the gateway (positive control)', async () => {
    cookieState.value = await sealData({ authenticated: true }, { password: sessionOptions.password });
    const res = await call();
    expect(res.status).toBe(200);
    expect(gatewayFetch).toHaveBeenCalledTimes(GATEWAY_CALLS[file] ?? 1);
  });
});

it('every app/api route outside /api/auth is covered above', () => {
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
  const protectedRoutes = found.filter(f => !f.startsWith('auth/')).sort();
  expect(protectedRoutes).toEqual(Object.keys(ROUTES).sort());
});
