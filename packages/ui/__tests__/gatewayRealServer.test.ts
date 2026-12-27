// @vitest-environment node
// gatewayFetch and the approve/reject proxies against a real local HTTP
// server (not a mocked fetch): "nothing was sent" only when no connection was
// made; a connection that drops after the gateway received the request is
// reported as unconfirmed.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { NextRequest } from 'next/server';
import { sealData } from 'iron-session';

const cookieState = vi.hoisted(() => ({ value: undefined as string | undefined }));
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (name: string) => (cookieState.value === undefined ? undefined : { name, value: cookieState.value }),
    set: vi.fn(), delete: vi.fn(),
  }),
}));

const APP_URL = 'http://localhost:3001';
const ID = '6f1c2b0e-3d4a-4f5b-9c8d-7e6f5a4b3c2d';
const BYPASS = { 'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware' };

type Handler = (req: IncomingMessage, res: ServerResponse, body: string) => void;
let handler: Handler;
let received: Array<{ method?: string; url?: string; body: string }>;
let server: Server;
let base: string;

function listen(): Promise<Server> {
  const s = createServer((req, res) => {
    let body = '';
    req.on('data', (c: Buffer) => { body += c.toString(); });
    req.on('end', () => {
      received.push({ method: req.method, url: req.url, body });
      handler(req, res, body);
    });
  });
  return new Promise(resolve => s.listen(0, '127.0.0.1', () => resolve(s)));
}

/** A port on 127.0.0.1 with nothing listening: bound, then closed. */
async function closedPort(): Promise<number> {
  const s = await listen();
  const { port } = s.address() as AddressInfo;
  await new Promise<void>(r => s.close(() => r()));
  return port;
}

async function load(gatewayUrl: string) {
  vi.resetModules();
  process.env.GATEWAY_URL = gatewayUrl;
  process.env.APPROVER_TOKEN = 'throwaway-ui-token';
  process.env.NEXT_PUBLIC_APP_URL = APP_URL;
  const [gw, approve, reject, session] = await Promise.all([
    import('@/lib/gateway'),
    import('@/app/api/approval/[id]/approve/route'),
    import('@/app/api/approval/[id]/reject/route'),
    import('@/lib/session'),
  ]);
  cookieState.value = await sealData({ authenticated: true }, { password: session.sessionOptions.password, ttl: session.sessionOptions.ttl });
  return { gatewayFetch: gw.gatewayFetch, approve: approve.POST, reject: reject.POST };
}

function decide(route: (req: NextRequest, ctx: { params: Promise<{ id: string }> }) => Promise<Response>, verb: 'approve' | 'reject') {
  const body = verb === 'approve' ? { binding_hash: 'a'.repeat(64) } : { rejection_note: 'no' };
  return route(new NextRequest(`${APP_URL}/api/approval/${ID}/${verb}`, {
    method: 'POST',
    headers: { ...BYPASS, Origin: APP_URL, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }), { params: Promise.resolve({ id: ID }) });
}

const saved = { url: process.env.GATEWAY_URL, token: process.env.APPROVER_TOKEN };
beforeEach(async () => {
  received = [];
  handler = (_req, res) => { res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}'); };
  server = await listen();
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterEach(async () => {
  server.closeAllConnections();
  await new Promise<void>(r => server.close(() => r()));
});
afterAll(() => {
  if (saved.url === undefined) delete process.env.GATEWAY_URL; else process.env.GATEWAY_URL = saved.url;
  if (saved.token === undefined) delete process.env.APPROVER_TOKEN; else process.env.APPROVER_TOKEN = saved.token;
});

describe('the failures themselves (plain fetch, to pin what Node reports)', () => {
  it('nothing listening: TypeError caused by ECONNREFUSED', async () => {
    const port = await closedPort();
    const err = await fetch(`http://127.0.0.1:${port}/x`).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(TypeError);
    expect((err as { cause?: { code?: string } }).cause?.code).toBe('ECONNREFUSED');
  });

  it('server got the request, then the socket closed: TypeError caused by UND_ERR_SOCKET', async () => {
    handler = (req) => { req.socket.destroy(); };
    const err = await fetch(`${base}/x`, { method: 'POST', body: '{}' }).then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(TypeError);
    expect((err as { cause?: { code?: string } }).cause?.code).toBe('UND_ERR_SOCKET');
    expect(received).toHaveLength(1);
  });
});

describe('gatewayFetch against a real server', () => {
  it('nothing listening → GATEWAY_UNREACHABLE (no connection was made)', async () => {
    const { gatewayFetch } = await load(`http://127.0.0.1:${await closedPort()}`);
    const res = await gatewayFetch('/health');
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_UNREACHABLE' });
  });

  it('the gateway received the request, then the connection dropped → GATEWAY_CONNECTION_LOST, not "unreachable"', async () => {
    handler = (req) => { req.socket.destroy(); };
    const { gatewayFetch } = await load(base);
    const res = await gatewayFetch(`/approval/${ID}/approve`, { method: 'POST', body: '{}' });
    expect(received).toHaveLength(1);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_CONNECTION_LOST' });
  });

  it('sends the UI token, never anything from the browser', async () => {
    const { gatewayFetch } = await load(base);
    let auth: string | undefined;
    handler = (req, res) => { auth = req.headers.authorization; res.writeHead(200).end('{}'); };
    await gatewayFetch('/catalog');
    expect(auth).toBe('Bearer throwaway-ui-token');
  });
});

describe.each(['approve', 'reject'] as const)('%s proxy against a real server', (verb) => {
  const route = async () => {
    const m = await load(base);
    return verb === 'approve' ? m.approve : m.reject;
  };

  it('gateway down (nothing listening) → 502 GATEWAY_UNREACHABLE: the panel may say nothing was sent', async () => {
    const m = await load(`http://127.0.0.1:${await closedPort()}`);
    const res = await decide(verb === 'approve' ? m.approve : m.reject, verb);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_UNREACHABLE' });
  });

  it('gateway received it, then the socket closed before any answer → 502 GATEWAY_CONNECTION_LOST (unconfirmed)', async () => {
    handler = (req) => { req.socket.destroy(); };
    const res = await decide(await route(), verb);
    expect(received.map(r => r.url)).toEqual([`/approval/${ID}/${verb}`]);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_CONNECTION_LOST' });
  });

  it('gateway answered 200 but the body was cut off → 502 GATEWAY_CONNECTION_LOST, never a 200', async () => {
    handler = (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': '100' });
      res.write('{"ok":tr');
      setTimeout(() => res.socket?.destroy(), 10);
    };
    const res = await decide(await route(), verb);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_CONNECTION_LOST' });
  });

  it('gateway answered with an HTML error page → 502 GATEWAY_BAD_RESPONSE', async () => {
    handler = (_req, res) => { res.writeHead(200, { 'content-type': 'text/html' }).end('<html>ok?</html>'); };
    const res = await decide(await route(), verb);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_BAD_RESPONSE' });
  });

  it('gateway refused the UI token (its own 401 Unauthorized) → 502 GATEWAY_AUTH_FAILED, not a 401', async () => {
    handler = (_req, res) => {
      res.writeHead(401, { 'content-type': 'application/json', 'www-authenticate': 'Bearer' }).end('{"error":"Unauthorized"}');
    };
    const res = await decide(await route(), verb);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ error: 'GATEWAY_AUTH_FAILED' });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('a normal answer passes through with no-store', async () => {
    handler = (_req, res, body) => { res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ echoed: JSON.parse(body) as unknown })); };
    const res = await decide(await route(), verb);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(received).toHaveLength(1);
  });
});
