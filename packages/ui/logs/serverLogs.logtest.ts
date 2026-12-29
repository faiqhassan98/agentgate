/**
 * Black-box check of the BUILT UI server (`next start`, needs `npm run build`).
 *
 * Starts the UI in production mode with canary values for APPROVER_TOKEN and
 * SESSION_PASSWORD, against a hostile mock gateway whose responses quote a
 * payload canary (and one that isn't JSON, one 500, one dropped connection).
 * It signs in, uses the API routes and pages, sends a wrong token, then makes
 * the server raise an uncaught exception, an unhandled rejection and a
 * console.error with an Error (logs/fixtures/trigger.cjs, on SIGUSR2).
 * Everything the server writes to stdout and stderr is captured: no canary
 * may appear, and the errors must be printed without their messages.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer as createHttpServer, type Server } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const UI_DIR = process.env['PACTRA_UI_DIR'] ?? join(__dirname, '..');
const NEXT_BIN = join(UI_DIR, 'node_modules', 'next', 'dist', 'bin', 'next');
const TRIGGER = join(__dirname, 'fixtures', 'trigger.cjs');

const C = {
  approverToken:   'uiAPPROVERcanary-7f3a9c1e5b2d4a60-x9q7w5e3',
  sessionPassword: 'uiSESSIONcanary-2b8e6d4f0a1c3e57-x9q7w5e3',
  payloadText:     'uiPAYLOADcanary-9d1f3b5a7c2e4068-x9q7w5e3',
  wrongToken:      'uiWRONGcanary-4e6a8c0b2d1f3a59-x9q7w5e3',
  trigger:         'uiTRIGGERcanary-1a3c5e7b9d0f2468-x9q7w5e3',
  query:           'uiQUERYcanary-8b6d4f2a0c1e3579-x9q7w5e3',
};
const RUN_ID = '6f1c2b0e-3d4a-4f5b-9c8d-7e6f5a4b3c2d';

let stdout = '';
let stderr = '';
let child: ChildProcess | undefined;
let exitCode: number | null = null;
let gateway: Server;
let base = '';
let home = '';
let sessionCookie = '';
let gatewayCalls = 0;

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createNetServer();
    s.listen(0, '127.0.0.1', () => {
      const a = s.address();
      s.close(() => (a && typeof a === 'object' ? resolve(a.port) : reject(new Error('no port'))));
    });
  });
}

async function waitFor(what: string, cond: () => boolean | Promise<boolean>, ms = 30_000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${what}`);
}

/** Names (never values) of the canaries found in the output. */
function leaked(out: string, extra: Record<string, string> = {}): string[] {
  return Object.entries({ ...C, ...extra })
    .filter(([, v]) => v && [v, JSON.stringify(v).slice(1, -1), encodeURIComponent(v)].some(f => out.includes(f)))
    .map(([k]) => k);
}

async function ui(path: string, init: RequestInit = {}): Promise<number> {
  const headers = new Headers(init.headers);
  if (sessionCookie) headers.set('Cookie', sessionCookie);
  const res = await fetch(base + path, { ...init, headers, redirect: 'manual' });
  await res.arrayBuffer().catch(() => undefined);
  return res.status;
}

beforeAll(async () => {
  if (!existsSync(join(UI_DIR, '.next', 'BUILD_ID'))) throw new Error('UI build not found; run npm run build first');

  // Hostile mock gateway.
  gateway = createHttpServer((req, res) => {
    gatewayCalls++;
    const path = (req.url ?? '').split('?')[0] ?? '';
    const send = (status: number, body: string) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(body); };
    if (path === '/runs') return send(200, JSON.stringify({ runs: [{ id: RUN_ID, tool_name: C.payloadText, payload: { text: C.payloadText } }], next_cursor: null }));
    if (path === '/catalog') return send(200, `{"tools": [${C.payloadText}`); // not JSON
    if (path.startsWith('/audit')) return send(500, JSON.stringify({ error: 'internal', detail: C.payloadText }));
    if (path === '/circuit-breakers') { req.socket.destroy(); return; }
    if (path.endsWith('/detail')) return send(200, JSON.stringify({ payload: { text: C.payloadText }, binding_hash: 'a'.repeat(64) }));
    return send(404, JSON.stringify({ error: 'NOT_FOUND', detail: C.payloadText }));
  });
  await new Promise<void>(r => gateway.listen(0, '127.0.0.1', () => r()));
  const gw = gateway.address();
  if (!gw || typeof gw !== 'object') throw new Error('no gateway port');

  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  home = mkdtempSync(join(tmpdir(), 'pactra-ui-logs-'));
  child = spawn(process.execPath, [NEXT_BIN, 'start', '-p', String(port), '-H', '127.0.0.1'], {
    cwd: UI_DIR,
    env: {
      PATH: process.env['PATH'], HOME: home, NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1',
      APP_URL: base, SESSION_PASSWORD: C.sessionPassword, APPROVER_TOKEN: C.approverToken,
      GATEWAY_URL: `http://127.0.0.1:${gw.port}`,
      NODE_OPTIONS: `--require ${JSON.stringify(TRIGGER)}` /* quoted: the path may contain spaces */, TRIGGER_CANARY: C.trigger,
      TRIGGER_COOKIE_FILE: join(home, 'session-cookie.txt'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout!.setEncoding('utf8').on('data', (d: string) => { stdout += d; });
  child.stderr!.setEncoding('utf8').on('data', (d: string) => { stderr += d; });
  child.on('exit', code => { exitCode = code; });
  await waitFor('UI to listen', async () => {
    if (exitCode !== null) return true;
    try { return (await fetch(`${base}/login`, { redirect: 'manual' })).status > 0; } catch { return false; }
  }, 60_000);
  if (exitCode !== null) throw new Error(`UI exited during start (code ${exitCode}): ${(stdout + stderr).slice(-600)}`);
});

afterAll(async () => {
  if (child && exitCode === null) {
    child.kill('SIGTERM');
    await waitFor('UI to exit', () => exitCode !== null, 10_000).catch(() => child?.kill('SIGKILL'));
  }
  await new Promise<void>(r => (gateway ? gateway.close(() => r()) : r()));
  if (home) rmSync(home, { recursive: true, force: true });
});

describe('built UI server: output never contains secrets or payload text', () => {
  it('sign-in: wrong token, then the right one', async () => {
    const login = (token: string) => fetch(`${base}/api/auth/login?x=${C.query}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ token }),
    });
    expect((await login(C.wrongToken)).status).toBe(401);
    const ok = await login(C.approverToken);
    expect(ok.status).toBe(200);
    sessionCookie = (ok.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    expect(sessionCookie).toMatch(/=/);
  });

  it('API routes against a hostile gateway; pages', async () => {
    expect(await ui('/api/runs')).toBe(200);
    expect(await ui('/api/catalog')).toBe(502);
    expect(await ui('/api/audit')).toBe(500);
    expect(await ui('/api/circuit-breakers')).toBe(502);
    expect(await ui(`/api/approval/${RUN_ID}/detail`)).toBe(200);
    expect(await ui('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: `{"token": "${C.payloadText}` })).toBe(400);
    expect(await ui('/')).toBe(200);
    expect(await ui('/system')).toBe(200);
    expect(await ui(`/no-such-page?q=${C.query}`)).toBe(404);
    expect(gatewayCalls).toBeGreaterThan(0);
  });

  it('uncaught exception, unhandled rejection and console.error with an Error', async () => {
    // The real session cookie, for the trigger to throw and print (see fixtures/trigger.cjs).
    writeFileSync(join(home, 'session-cookie.txt'), sessionCookie);
    child!.kill('SIGUSR2');
    await waitFor('trigger to finish', () => stdout.includes('TRIGGER_DONE'));
    await new Promise(r => setTimeout(r, 300));
    expect(exitCode).toBeNull(); // Next.js logs these and keeps serving
    const out = stdout + stderr;
    expect(out).toContain('uncaughtException');
    expect(out).toContain('unhandledRejection');
    expect(out.match(/\(message omitted\)/g)?.length ?? 0).toBeGreaterThanOrEqual(3);
    expect(out).toContain('direct stderr write token=[Redacted]');
    // The session cookie as a thrown string, inside a rejected object, and printed.
    expect(out).toContain('thrown string with pactra_session=[Redacted]');
    expect(out).toContain('plain string pactra_session=[Redacted]');
    expect(out).toContain("cookie: 'theme=dark; pactra_session=[Redacted]'");
    expect(out).toContain('bare seal [Redacted]');
  });

  it('no token, session password, cookie or payload text in any output', () => {
    const sealed = sessionCookie.split('=').slice(1).join('=');
    expect(sealed.startsWith('Fe26.2*')).toBe(true);
    // The whole seal, and any long piece of it.
    expect(leaked(stdout + stderr, { sessionCookie: sealed, sealPart: sealed.slice(20, 60) })).toEqual([]);
    expect(stdout + stderr).not.toMatch(/Fe26\.2\*[A-Za-z0-9]/);
    expect(stdout + stderr).not.toMatch(/Bearer (?!\[Redacted\])/);
  });
});
