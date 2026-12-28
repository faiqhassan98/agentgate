import { render, screen } from '@testing-library/react';
import { vi, afterEach } from 'vitest';
import { passThroughJson } from '@/lib/proxy';
import { FetchError, fetchJsonShared } from '@/lib/fetchJson';
import { actionErrorText, isGatewayBusy, isGatewayUnreachable } from '@/lib/gatewayErrors';
import { LoadError } from '@/components/ui/LoadError';

// 429 means "try again later": never an outage, never "nothing happened"
// unless the request really wasn't sent.

afterEach(() => { vi.unstubAllGlobals(); });

describe('429 from the gateway or the UI gate', () => {
  it('the proxy passes it on with its Retry-After hint', async () => {
    const res = await passThroughJson(new Response(JSON.stringify({ error: 'RATE_LIMITED' }), {
      status: 429, headers: { 'content-type': 'application/json', 'Retry-After': '2' },
    }));
    expect(res.status).toBe(429);
    expect(res.headers.get('Retry-After')).toBe('2');
    expect(await res.json()).toEqual({ error: 'RATE_LIMITED' });
  });

  it('is "busy", not "unreachable"', () => {
    const busy = new FetchError(429, 'RATE_LIMITED');
    expect(isGatewayBusy(busy)).toBe(true);
    expect(isGatewayUnreachable(busy)).toBe(false);
    expect(isGatewayBusy(new FetchError(502, 'GATEWAY_UNREACHABLE'))).toBe(false);
    expect(isGatewayBusy(new Error('x'))).toBe(false);
  });

  it('approve/reject: says it was not sent and to try again', () => {
    for (const code of ['RATE_LIMITED', 'AUTH_RATE_LIMITED', null]) {
      expect(actionErrorText('Approve', code, 429)).toBe("The gateway is busy, so this wasn’t sent. Try again in a moment.");
    }
  });

  it('a load error says the gateway is busy and that it will try again, with the last success', () => {
    const at = Date.UTC(2026, 0, 1, 12, 0, 0);
    render(<LoadError title="Couldn't load the queue." error={new FetchError(429, 'RATE_LIMITED')} onRetry={() => {}} lastOkAt={at} />);
    expect(screen.getByText('The gateway is busy')).toBeInTheDocument();
    expect(document.body).toHaveTextContent('This will try again shortly.');
    expect(document.body).not.toHaveTextContent(/unreachable/i);
    expect(document.querySelector('[data-last-ok]')).toHaveTextContent('Last successful check at');
  });
});

describe('fetchJsonShared', () => {
  it('two requests for the same URL at once send one; later ones send again', async () => {
    const fetchMock = vi.fn(async () => new Response('{"n":1}', { status: 200, headers: { 'content-type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    const [a, b] = await Promise.all([fetchJsonShared('/api/runs?x=1'), fetchJsonShared('/api/runs?x=1')]);
    expect(a).toEqual({ n: 1 });
    expect(b).toBe(a);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await fetchJsonShared('/api/runs?x=1');
    await fetchJsonShared('/api/runs?x=2');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('an error is shared too, and not kept', async () => {
    const fetchMock = vi.fn(async () => new Response('{"error":"RATE_LIMITED"}', { status: 429 }));
    vi.stubGlobal('fetch', fetchMock);
    const results = await Promise.allSettled([fetchJsonShared('/api/audit'), fetchJsonShared('/api/audit')]);
    expect(results.map(r => r.status)).toEqual(['rejected', 'rejected']);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await expect(fetchJsonShared('/api/audit')).rejects.toBeInstanceOf(FetchError);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
