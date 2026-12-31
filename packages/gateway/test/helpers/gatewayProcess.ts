/**
 * Starts the BUILT gateway (dist/server.js, or PACTRA_SERVER_JS) as a child
 * process for black-box tests, with test/fixtures/fetchStub.cjs preloaded so
 * GitHub and Slack calls never leave the machine.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { Client } from 'pg';
import { testDatabaseUrl } from './testDb';
import { keyCheckValue } from '@gateway/audit/keyRegistry';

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

/**
 * Registers the audit key ids of `env` (AUDIT_HMAC_KEYS) as the database owner,
 * as the upgrade and rotation steps do (register-audit-keys, docs/operations.md):
 * the gateway refuses to start with an active key id that isn't registered
 * (migration 029), or a registered id in its ring with no matching check value
 * (031). A check value already set is kept (a ring with another value is then
 * refused, as in production). Unlike register-audit-keys, the earliest event
 * under an id isn't checked first (keyCheck.integration.test.ts tests that).
 * Skipped before migration 029, and when env.PACTRA_TEST_NO_REGISTER is set
 * (tests of those refusals).
 */
export async function registerAuditKeyIds(env: NodeJS.ProcessEnv, url = testDatabaseUrl()): Promise<void> {
  const entries = (env['AUDIT_HMAC_KEYS'] ?? '').split(',').map(e => ({ id: e.slice(0, Math.max(e.indexOf(':'), 0)), key: e.slice(e.indexOf(':') + 1) }))
    .filter(e => e.id.length > 0);
  if (entries.length === 0) return;
  const c = new Client({ connectionString: url });
  await c.connect();
  try {
    const { rows } = await c.query<{ ok: boolean; v031: boolean }>(
      `SELECT to_regclass('public.audit_key_registry') IS NOT NULL AS ok,
              EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('public.audit_key_registry') AND attname = 'check_value') AS v031`);
    if (!rows[0]!.ok) return;
    if (!rows[0]!.v031) {
      await c.query('INSERT INTO audit_key_registry (key_id) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING', [entries.map(e => e.id)]);
      return;
    }
    await c.query(
      `INSERT INTO audit_key_registry (key_id, check_value) SELECT * FROM unnest($1::text[], $2::text[])
       ON CONFLICT (key_id) DO UPDATE SET check_value = COALESCE(audit_key_registry.check_value, EXCLUDED.check_value)`,
      [entries.map(e => e.id), entries.map(e => keyCheckValue(e.key, e.id))]);
  } finally {
    await c.end();
  }
}

export async function startGateway(name: string, env: NodeJS.ProcessEnv): Promise<GatewayProcess> {
  if (!existsSync(SERVER_JS)) throw new Error(`built server not found at ${SERVER_JS}; run npm run build first`);
  if (env['PACTRA_TEST_NO_REGISTER'] === undefined) await registerAuditKeyIds(env);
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

  try {
    await waitFor(`gateway ${name} to listen`, async () => {
      if (exit !== null) return true;
      try { return (await fetch(`${base}/health`)).ok; } catch { return false; }
    });
  } catch (e) {
    child.kill('SIGKILL');
    throw new Error(`${(e as Error).message}; last line: ${out.trim().split('\n').pop()?.slice(0, 600) ?? ''} ${err.trim().slice(-300)}`);
  }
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
