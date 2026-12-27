import { gatewayFetch } from '@/lib/gateway';

describe('gatewayFetch', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('returns 502 when fetch throws a TimeoutError DOMException', async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(
      new DOMException('signal timed out', 'TimeoutError'),
    );
    const res = await gatewayFetch('/test');
    expect(res.status).toBe(502);
    const body = await res.json() as { error: string };
    expect(body.error).toBe('GATEWAY_TIMEOUT');
  });

  it('returns 502 when fetch throws an AbortError DOMException', async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(
      new DOMException('aborted', 'AbortError'),
    );
    const res = await gatewayFetch('/test');
    expect(res.status).toBe(502);
  });

  it('re-throws non-timeout, non-TypeError errors', async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new Error('unexpected failure'));
    await expect(gatewayFetch('/test')).rejects.toThrow('unexpected failure');
  });

  // A TypeError alone doesn't prove nothing was sent: only a cause that shows
  // no connection was made does (see the ECONNREFUSED test below).
  it('returns 502 GATEWAY_CONNECTION_LOST for a TypeError with no cause (fetch failed)', async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('fetch failed'));
    const res = await gatewayFetch('/test');
    expect(res.status).toBe(502);
    const body = await res.json() as { error: string };
    expect(body.error).toBe('GATEWAY_CONNECTION_LOST');
  });

  it('returns 502 GATEWAY_UNREACHABLE for a TypeError with ECONNREFUSED cause', async () => {
    const cause = Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:3000'), { code: 'ECONNREFUSED' });
    globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('fetch failed', { cause }));
    const res = await gatewayFetch('/test');
    expect(res.status).toBe(502);
    const body = await res.json() as { error: string };
    expect(body.error).toBe('GATEWAY_UNREACHABLE');
  });
});
