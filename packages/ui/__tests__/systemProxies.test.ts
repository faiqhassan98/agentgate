// @vitest-environment node
import { sealData } from 'iron-session';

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
import * as systemStatus from '@/app/api/system/status/route';
import * as receiptKeys from '@/app/api/receipt-keys/route';

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const unreachable = () => json(502, { error: 'GATEWAY_UNREACHABLE' });

beforeEach(async () => {
  cookieState.value = await sealData({ authenticated: true }, { password: sessionOptions.password });
  vi.mocked(gatewayFetch).mockReset();
});

describe('GET /api/system/status', () => {
  it('reports /health and /ready separately, never cached', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async (path: string) =>
      path === '/health' ? json(200, { ok: true }) : json(503, { ok: false, reason: 'db_unavailable' }));
    const res = await systemStatus.GET();
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({
      health: { status: 200, body: { ok: true } },
      ready: { status: 503, body: { ok: false, reason: 'db_unavailable' } },
    });
    expect(vi.mocked(gatewayFetch).mock.calls.map(c => c[0]).sort()).toEqual(['/health', '/ready']);
  });

  it('gateway down for both probes → 502 with the proxy code (the UI shows the unreachable state)', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async () => unreachable());
    const res = await systemStatus.GET();
    expect(res.status).toBe(502);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({ error: 'GATEWAY_UNREACHABLE' });
  });

  it('a non-JSON body (proxy error page) is reported as null, not thrown', async () => {
    vi.mocked(gatewayFetch).mockImplementation(async (path: string) =>
      path === '/health' ? new Response('<html>bad gateway</html>', { status: 502 }) : json(200, { ok: true }));
    const res = await systemStatus.GET();
    expect(res.status).toBe(200);
    expect((await res.json()).health).toEqual({ status: 502, body: null });
  });
});

describe('GET /api/receipt-keys', () => {
  it('passes the key list through, never cached', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(json(200, { keys: [{ id: 'k1', public_key_pem: 'PEM', active: true }] }));
    const res = await receiptKeys.GET();
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({ keys: [{ id: 'k1', public_key_pem: 'PEM', active: true }] });
    expect(gatewayFetch).toHaveBeenCalledWith('/receipt-keys');
  });

  it('gateway down → its 502 code, no-store', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(unreachable());
    const res = await receiptKeys.GET();
    expect(res.status).toBe(502);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({ error: 'GATEWAY_UNREACHABLE' });
  });

  it('non-JSON from the gateway → 502 GATEWAY_BAD_RESPONSE instead of a crash', async () => {
    vi.mocked(gatewayFetch).mockResolvedValue(new Response('oops', { status: 200 }));
    const res = await receiptKeys.GET();
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_BAD_RESPONSE' });
  });
});
