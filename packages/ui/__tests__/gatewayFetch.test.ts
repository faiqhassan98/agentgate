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

  it('re-throws non-timeout errors', async () => {
    globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('network failure'));
    await expect(gatewayFetch('/test')).rejects.toThrow('network failure');
  });
});
