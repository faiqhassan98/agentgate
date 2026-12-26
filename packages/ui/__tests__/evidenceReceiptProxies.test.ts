// @vitest-environment node
import { sealData } from 'iron-session';
import { NextRequest } from 'next/server';

const cookieState = vi.hoisted(() => ({ value: undefined as string | undefined }));
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (name: string) => (cookieState.value === undefined ? undefined : { name, value: cookieState.value }),
    set: vi.fn(), delete: vi.fn(),
  }),
}));
vi.mock('@/lib/gateway', () => ({ gatewayFetch: vi.fn() }));

import { gatewayFetch } from '@/lib/gateway';
import { sessionOptions } from '@/lib/session';
import * as evidence from '@/app/api/actions/[id]/evidence/route';
import * as receipt from '@/app/api/approval/[id]/receipt/route';

const APP_URL = 'http://localhost:3001';
const ID = '6f1c2b0e-3d4a-4f5b-9c8d-7e6f5a4b3c2d';
const BYPASS = { 'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware' };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const params = (id = ID) => ({ params: Promise.resolve({ id }) });

function postEvidence(id = ID, headers: Record<string, string> = { Origin: APP_URL }) {
  return evidence.POST(new NextRequest(`${APP_URL}/api/actions/${id}/evidence`, { method: 'POST', headers: { ...BYPASS, ...headers } }), params(id));
}
function getReceipt(id = ID) {
  return receipt.GET(new NextRequest(`${APP_URL}/api/approval/${id}/receipt`, { headers: BYPASS }), params(id));
}

beforeAll(() => { process.env.NEXT_PUBLIC_APP_URL = APP_URL; });
beforeEach(async () => {
  cookieState.value = await sealData({ authenticated: true }, { password: sessionOptions.password });
  vi.mocked(gatewayFetch).mockReset();
});

describe('POST /api/actions/:id/evidence', () => {
  // Non-ASCII, escapes and odd spacing: any re-serialisation would change these bytes.
  const BUNDLE = '{"v":1,"bundle_kind":"single_run","exported_at":"2026-12-26T12:00:00.000Z","key_id":"k1",\n "runs":[{"approver":"approvér ✓ 𝄞","n":1.50}],"embedded_keys":[],"signature":"c2ln"}';

  it('only POST is exported: a GET (link, prefetch) can never trigger an export', () => {
    expect(Object.keys(evidence)).toEqual(['POST']);
  });

  it('passes the gateway body through byte for byte, never cached, as an attachment', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(new Response(new TextEncoder().encode(BUNDLE), { status: 200, headers: { 'content-type': 'application/json' } }));
    const res = await postEvidence();
    expect(res.status).toBe(200);
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(new TextEncoder().encode(BUNDLE));
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expect(res.headers.get('content-disposition')).toBe(`attachment; filename="pactra-evidence-${ID}.json"`);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(gatewayFetch).toHaveBeenCalledWith(`/actions/${ID}/evidence`, { method: 'GET' });
  });

  it('cross-origin, or no Origin/Referer → 403 and the gateway (and its audit event) is never reached', async () => {
    const cases: Record<string, string>[] = [{ Origin: 'https://evil.example' }, {}, { Referer: 'https://evil.example/x' }];
    for (const headers of cases) {
      const res = await postEvidence(ID, headers);
      expect(res.status).toBe(403);
      expect(res.headers.get('cache-control')).toBe('no-store');
    }
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it('a non-UUID run ID → 400, gateway never called', async () => {
    for (const bad of ['not-a-uuid', '../receipt-keys', `${ID}x`, '00000000-0000-4000-8000-00000000000g']) {
      const res = await postEvidence(bad);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ error: 'INVALID_ID' });
    }
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it('no session → 401 before the origin and ID checks', async () => {
    cookieState.value = undefined;
    const res = await postEvidence('bad', { Origin: 'https://evil.example' });
    expect(res.status).toBe(401);
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it.each([
    [409, { error: 'RUN_NOT_TERMINAL' }],
    [404, { error: 'NOT_FOUND' }],
    [503, { error: 'EVIDENCE_SERVICE_UNAVAILABLE' }],
    [502, { error: 'GATEWAY_UNREACHABLE' }],
    [502, { error: 'GATEWAY_TIMEOUT' }],
  ])('gateway %s is passed on as JSON, never cached', async (status, body) => {
    vi.mocked(gatewayFetch).mockResolvedValue(json(status, body));
    const res = await postEvidence();
    expect(res.status).toBe(status);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('content-disposition')).toBeNull();
    expect(await res.json()).toEqual(body);
  });

  it.each([
    ['HTML', '<html>proxy error</html>'],
    ['truncated JSON', '{"v":1,"runs":['],
  ])('a 200 that is %s → 502 GATEWAY_BAD_RESPONSE, nothing passed on', async (_n, text) => {
    vi.mocked(gatewayFetch).mockResolvedValue(new Response(text, { status: 200 }));
    const res = await postEvidence();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_BAD_RESPONSE' });
  });

  it('a 200 that is not valid UTF-8 → 502', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(new Response(new Uint8Array([0x7b, 0x22, 0xff, 0x22, 0x7d]), { status: 200 }));
    expect((await postEvidence()).status).toBe(502);
  });
});

describe('GET /api/approval/:id/receipt', () => {
  it('passes the stored receipt through, never cached', async () => {
    const body = { receipt: { v: 1, correlation_id: ID }, signature: 'abc' };
    vi.mocked(gatewayFetch).mockResolvedValue(json(200, body));
    const res = await getReceipt();
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual(body);
    expect(gatewayFetch).toHaveBeenCalledWith(`/approval/${ID}/receipt`);
  });

  it('404 (no receipt) stays a 404', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(json(404, { error: 'NOT_FOUND' }));
    const res = await getReceipt();
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'NOT_FOUND' });
  });

  it('a non-UUID run ID → 400, gateway never called', async () => {
    const res = await getReceipt('../../receipt-keys');
    expect(res.status).toBe(400);
    expect(gatewayFetch).not.toHaveBeenCalled();
  });

  it('gateway down → 502 with the proxy code; non-JSON → 502 GATEWAY_BAD_RESPONSE', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(json(502, { error: 'GATEWAY_UNREACHABLE' }));
    let res = await getReceipt();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_UNREACHABLE' });
    vi.mocked(gatewayFetch).mockResolvedValue(new Response('<html/>', { status: 200 }));
    res = await getReceipt();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_BAD_RESPONSE' });
  });

  it('no session → 401, gateway never called', async () => {
    cookieState.value = undefined;
    expect((await getReceipt()).status).toBe(401);
    expect(gatewayFetch).not.toHaveBeenCalled();
  });
});
