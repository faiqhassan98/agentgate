// @vitest-environment node
import { NextRequest } from 'next/server';

vi.mock('next/headers', () => ({
  cookies: async () => ({ get: () => undefined, set: vi.fn(), delete: vi.fn() }),
}));

import { middleware } from '@/middleware';

const BASE = 'http://localhost:3001';
const req = (path: string) => new NextRequest(`${BASE}${path}`);

describe('middleware without a session', () => {
  it.each(['/pactra-loader.gif', '/icon.svg', '/favicon.ico'])('lets %s through', async (path) => {
    const res = await middleware(req(path));
    expect(res.headers.get('x-middleware-next')).toBe('1');
    expect(res.headers.get('location')).toBeNull();
  });

  it('still redirects pages to /login', async () => {
    const res = await middleware(req('/history'));
    expect(res.status).toBe(307);
    expect(new URL(res.headers.get('location')!).pathname).toBe('/login');
  });

  it('still protects other public/ files', async () => {
    const res = await middleware(req('/token-preview.html'));
    expect(new URL(res.headers.get('location')!).pathname).toBe('/login');
  });

  it('does not allow look-alike paths', async () => {
    const res = await middleware(req('/pactra-loader.gif/../history'));
    expect(res.headers.get('x-middleware-next')).toBeNull();
  });

  it('returns 401 for API routes', async () => {
    const res = await middleware(req('/api/runs'));
    expect(res.status).toBe(401);
  });
});
