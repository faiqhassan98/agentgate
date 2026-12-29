/**
 * Starts the BUILT gateway (dist/server.js, or PACTRA_SERVER_JS) as a child
 * process for black-box tests, with test/fixtures/fetchStub.cjs preloaded so
 * GitHub and Slack calls never leave the machine.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';

export const SERVER_JS = process.env['PACTRA_SERVER_JS'] ?? join(__dirname, '..', '..', 'dist', 'server.js');
export const DIST_DIR = join(SERVER_JS, '..');
export const FETCH_STUB = join(__dirname, '..', 'fixtures', 'fetchStub.cjs');

export async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => (addr && typeof addr === 'object' ? resolve(addr.port) : reject(new Error('no port'))));
    });
  });
}

export async function waitFor(what: string, cond: () => boolean | Promise<boolean>, ms = 20_000, stepMs = 100): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise(r => setTimeout(r, stepMs));
  }
  throw new Error(`timed out waiting for ${what}`);
}

export interface GatewayProcess {
  readonly name: string;
  readonly base: string;
  readonly child: ChildProcess;
  /** Exit code (or signal name) once the process has exited; null while it runs. */
  exit(): number | string | null;
  stdout(): string;
  stderr(): string;
  /** Sends a signal and waits for the process to exit. */
  stop(signal?: NodeJS.Signals): Promise<void>;
}

export async function startGateway(name: string, env: NodeJS.ProcessEnv): Promise<GatewayProcess> {
  if (!existsSync(SERVER_JS)) throw new Error(`built server not found at ${SERVER_JS}; run npm run build first`);
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  let out = '';
  let err = '';
  let exit: number | string | null = null;
  const child = spawn(process.execPath, ['--require', FETCH_STUB, SERVER_JS], {
    env: { PATH: process.env['PATH'], HOST: '127.0.0.1', PORT: String(port), FETCH_STUB_NAME: name, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout!.setEncoding('utf8').on('data', (d: string) => { out += d; });
  child.stderr!.setEncoding('utf8').on('data', (d: string) => { err += d; });
  const exited = new Promise<void>(resolve => child.on('exit', (code, sig) => { exit = code ?? sig ?? 'unknown'; resolve(); }));

  await waitFor(`gateway ${name} to listen`, async () => {
    if (exit !== null) return true;
    try { return (await fetch(`${base}/health`)).ok; } catch { return false; }
  });
  if (exit !== null) {
    throw new Error(`gateway ${name} exited during start (${String(exit)}); last line: ${out.trim().split('\n').pop()?.slice(0, 600) ?? ''}`);
  }

  return {
    name, base, child,
    exit: () => exit,
    stdout: () => out,
    stderr: () => err,
    async stop(signal: NodeJS.Signals = 'SIGTERM') {
      if (exit !== null) return;
      child.kill(signal);
      let t: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([exited, new Promise(r => { t = setTimeout(r, 20_000); })]);
      clearTimeout(t);
    },
  };
}
