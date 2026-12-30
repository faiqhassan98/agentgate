/**
 * Tests that server.ts main() performs the superuser check BEFORE calling
 * app.listen — so a superuser connection never accepts requests.
 * Also verifies the headersTimeout < requestTimeout invariant.
 * Tests warnIfTrustProxy helper.
 */
import type { QueryResult } from 'pg';
import { warnIfTrustProxy, TRUST_PROXY_WARNING } from '../src/warnIfTrustProxy';
import { logs, clearLogs } from './helpers/logCapture';
jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));

// Set required env vars before importing loadConfig
process.env.AGENT_ID               = 'agent-001';
process.env.AGENT_TOKEN            = 'agent-token-that-is-32-chars-min';
process.env.APPROVER_ID            = 'approver-001';
process.env.APPROVER_TOKEN         = 'approver-token-that-is-32chars!!';
process.env.AUDIT_HMAC_KEYS         = `k1:test-audit-key-that-is-32-chars!!`;
process.env.AUDIT_HMAC_ACTIVE_KEY_ID = 'k1';
process.env.PAYLOAD_KEYS            = `k1:${'a'.repeat(64)}`;
process.env.PAYLOAD_ACTIVE_KEY_ID   = 'k1';
process.env.DATABASE_URL           = 'postgres://localhost/test';
process.env.REDACTION_HMAC_KEY     = 'test-redaction-key-is-32-chars!!';

// Mock pg so no real Postgres connection is ever attempted.
// jest.mock is hoisted before imports, so the Pool constructor below is replaced
// before server.ts (or its transitive imports) can run.
let mockQueryImpl: () => Promise<QueryResult>;
// A checked-out client (the startup clean-up of the login's stored settings, src/db/roleSettings.ts).
// Default: nothing stored. Records every statement it is sent.
let mockClientQuery: (text: string) => Promise<QueryResult> = () => Promise.resolve({ rows: [] } as unknown as QueryResult);
const mockClientSql: string[] = [];

jest.mock('pg', () => ({
  Pool: jest.fn().mockImplementation(() => ({
    // The audit key registry (migrations 029 to 031): k1, the ring's active key, is registered, not retired,
    // with the check value of the ring's k1 (an HMAC of a fixed text and the id, src/audit/keyRegistry.ts).
    query: jest.fn().mockImplementation((text: unknown) => /audit_key_registry/.test(String(text))
      ? Promise.resolve({ rows: [{
        ok: true, v030: true, v031: true, key_id: 'k1', retired: false,
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        check_value: (require('node:crypto') as typeof import('node:crypto')).createHmac('sha256', 'test-audit-key-that-is-32-chars!!')
          .update('pactra-audit-key-check-v1\nk1').digest('hex'),
      }] } as unknown as QueryResult)
      : mockQueryImpl()),
    connect: jest.fn().mockImplementation(() => Promise.resolve({
      query: jest.fn().mockImplementation((text: string) => { mockClientSql.push(text); return mockClientQuery(text); }),
      escapeIdentifier: (s: string) => `"${s.replace(/"/g, '""')}"`,
      escapeLiteral: (s: string) => `'${s.replace(/'/g, "''")}'`,
      on: jest.fn(), removeListener: jest.fn(), release: jest.fn(),
    })),
    on: jest.fn(),
    end: jest.fn().mockResolvedValue(undefined),
  })),
}));

// Mock createApp — the returned express app is passed to http.createServer
let mockListen: jest.Mock;
jest.mock('../src/app', () => ({
  createApp: jest.fn().mockImplementation(() => ({
    disable: jest.fn(),
    use: jest.fn(),
    stop: jest.fn(),
  })),
}));

// Mock createSweeper so sweeper timers never fire after tests end.
jest.mock('../src/sweeper', () => ({
  createSweeper: jest.fn().mockImplementation(() => ({
    start: jest.fn(),
    stop: jest.fn().mockResolvedValue(undefined),
  })),
}));

// Mock node:http so server.ts's createServer() returns an object whose
// listen method we can spy on. The factory closes over mockListen so it
// picks up whatever jest.fn() was assigned in beforeEach.
jest.mock('node:http', () => ({
  createServer: jest.fn().mockImplementation(() => ({
    get listen() { return mockListen; },
    set listen(_v) {},
    close: jest.fn(),
    closeIdleConnections: jest.fn(),
    closeAllConnections: jest.fn(),
    requestTimeout: 0,
    headersTimeout: 0,
    keepAliveTimeout: 0,
  })),
}));

// main() is importable without side effects because server.ts guards its
// auto-invocation with `require.main === module`.
import { main, SERVER_TIMEOUTS } from '../src/server';
import { join } from 'node:path';
import { CLEANUP_SESSION_OPTIONS } from '../src/db/roleSettings';
import { SESSION_PINS } from '../src/db/session';

describe('SERVER_TIMEOUTS constants', () => {
  it('headersTimeout is less than requestTimeout (prevents 431 masking request errors)', () => {
    expect(SERVER_TIMEOUTS.headersTimeout).toBeLessThan(SERVER_TIMEOUTS.requestTimeout);
  });

  it('keepAliveTimeout is greater than requestTimeout (keeps idle connections alive longer)', () => {
    expect(SERVER_TIMEOUTS.keepAliveTimeout).toBeGreaterThan(SERVER_TIMEOUTS.requestTimeout);
  });
});

describe('server main() — superuser guard', () => {
  let exitSpy: jest.SpyInstance;

  beforeEach(() => {
    mockListen = jest.fn((_port: number, _host: string, cb: () => void) => { cb(); return {} as never; });
    // Make process.exit throw so we can assert on it without killing Jest
    exitSpy = jest.spyOn(process, 'exit').mockImplementation((_code?) => {
      throw new Error(`process.exit(${_code})`);
    });
  });

  afterEach(() => {
    exitSpy.mockRestore();
  });

  it('calls process.exit(1) when rolsuper is true; listen is never called', async () => {
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: true }] } as QueryResult);
    await expect(main()).rejects.toThrow('process.exit(1)');
    expect(mockListen).not.toHaveBeenCalled();
  });

  it('calls process.exit(1) when the superuser query fails; listen is never called', async () => {
    mockQueryImpl = () => Promise.reject(new Error('connection refused'));
    await expect(main()).rejects.toThrow('process.exit(1)');
    expect(mockListen).not.toHaveBeenCalled();
  });

  it('calls listen (not exit) when rolsuper is false', async () => {
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: false, statement_timeout_ms: '5000' }] } as QueryResult);
    await main();
    expect(mockListen).toHaveBeenCalledTimes(1);
    expect(exitSpy).not.toHaveBeenCalled();
  });
  it('calls process.exit(1) when the role has no statement_timeout (0); listen is never called', async () => {
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: false, statement_timeout_ms: '0' }] } as QueryResult);
    await expect(main()).rejects.toThrow('process.exit(1)');
    expect(mockListen).not.toHaveBeenCalled();
  });

  it('the gateway pool gets TCP keepalive and a query timeout 5 s above the role statement_timeout', async () => {
    const { Pool } = jest.requireMock('pg') as { Pool: jest.Mock };
    Pool.mockClear();
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: false, statement_timeout_ms: '5000' }] } as QueryResult);
    await main();
    expect(Pool).toHaveBeenCalledTimes(3); // the clean-up connection, the short-lived probe, then the gateway pool
    // Every connection carries the session pins (src/db/session.ts); the clean-up one its own options first.
    expect(Pool.mock.calls[0]![0]).toMatchObject({ max: 1, options: `${CLEANUP_SESSION_OPTIONS} ${SESSION_PINS}` });
    expect(Pool.mock.calls[1]![0]).not.toHaveProperty('query_timeout');
    expect(Pool.mock.calls[1]![0]).toMatchObject({ options: SESSION_PINS });
    expect(Pool.mock.calls[2]![0]).toMatchObject({ keepAlive: true, keepAliveInitialDelayMillis: 10_000, query_timeout: 10_000 });
    expect(Pool.mock.calls[2]![0]).toMatchObject({ options: SESSION_PINS });
  });
});

// ---------------------------------------------------------------------------
// The login's stored session defaults are put right before the pool opens
// ---------------------------------------------------------------------------
describe('server main() — stored session defaults on the login', () => {
  let exitSpy: jest.SpyInstance;
  beforeEach(() => {
    mockListen = jest.fn((_port: number, _host: string, cb: () => void) => { cb(); return {} as never; });
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: false, statement_timeout_ms: '5000' }] } as QueryResult);
    exitSpy = jest.spyOn(process, 'exit').mockImplementation((_code?) => { throw new Error(`process.exit(${_code})`); });
    mockClientSql.length = 0;
    clearLogs();
  });
  afterEach(() => {
    exitSpy.mockRestore();
    mockClientQuery = () => Promise.resolve({ rows: [] } as unknown as QueryResult);
  });

  it('nothing but the two timeouts stored: no change, no alert, the gateway starts', async () => {
    mockClientQuery = text => Promise.resolve({ rows: /pg_db_role_setting/.test(text)
      ? [{ per_database: false, entry: 'statement_timeout=5s' }, { per_database: false, entry: 'lock_timeout=3s' }] : [] } as unknown as QueryResult);
    await main();
    expect(mockListen).toHaveBeenCalledTimes(1);
    expect(mockClientSql.filter(q => q.startsWith('ALTER ROLE'))).toEqual([]);
    expect(logs().some(l => l['step'] === 'db_role_settings_reset')).toBe(false);
  });

  it('a read-only default and a 1 ms timeout stored: removed and set back with a security alert (names only), then the gateway starts', async () => {
    mockClientQuery = text => Promise.resolve({ rows: /pg_db_role_setting/.test(text)
      ? [{ per_database: false, entry: 'default_transaction_read_only=on' }, { per_database: false, entry: 'statement_timeout=1ms' },
         { per_database: false, entry: 'lock_timeout=3s' }]
      : /current_database/.test(text) ? [{ name: 'agentgate' }] : [] } as unknown as QueryResult);
    await main();
    expect(mockListen).toHaveBeenCalledTimes(1);
    expect(mockClientSql.filter(q => q.startsWith('ALTER ROLE'))).toEqual([
      'ALTER ROLE SESSION_USER RESET ALL',
      'ALTER ROLE SESSION_USER IN DATABASE "agentgate" RESET ALL',
      `ALTER ROLE SESSION_USER SET statement_timeout = '5s'`,
      `ALTER ROLE SESSION_USER SET lock_timeout = '3s'`,
    ]);
    const alert = logs().find(l => l['step'] === 'db_role_settings_reset');
    expect(alert).toMatchObject({ level: 50, security: true, removed: ['default_transaction_read_only'], restored: ['statement_timeout'] });
    expect(JSON.stringify(alert)).not.toContain('1ms');
  });

  it('a superuser login is refused before anything is changed', async () => {
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: true }] } as QueryResult);
    await expect(main()).rejects.toThrow('process.exit(1)');
    expect(mockClientSql).toEqual([]);
  });

  it('the clean-up fails: exit(1), listen never called', async () => {
    mockClientQuery = () => Promise.reject(new Error('permission denied'));
    await expect(main()).rejects.toThrow('process.exit(1)');
    expect(mockListen).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// boot warning: warnIfMissingAllowlist wired into main()
// ---------------------------------------------------------------------------
describe('server main() — boot warning for missing allowlists', () => {
  let exitSpy: jest.SpyInstance;
  const allowlistWarned = (): boolean => logs().some(
    l => l['level'] === 40 && typeof l['msg'] === 'string' && l['msg'].includes('resourceAllowlist'),
  );

  beforeEach(() => {
    mockListen = jest.fn((_port: number, _host: string, cb: () => void) => { cb(); return {} as never; });
    mockQueryImpl = () => Promise.resolve({ rows: [{ rolsuper: false, statement_timeout_ms: '5000' }] } as QueryResult);
    exitSpy = jest.spyOn(process, 'exit').mockImplementation((_code?) => {
      throw new Error(`process.exit(${_code})`);
    });
    clearLogs();
  });

  afterEach(() => {
    exitSpy.mockRestore();
    delete process.env['CATALOG_PATH'];
  });

  it('logs a JSON warn when booting with tools.json (get_issue lacks resourceAllowlist)', async () => {
    process.env['CATALOG_PATH'] = join(__dirname, '..', 'config', 'tools.json');
    await main();
    expect(allowlistWarned()).toBe(true);
  });

  it('logs no resourceAllowlist warn when booting with tools.demo.json (all tools allowlisted)', async () => {
    process.env['CATALOG_PATH'] = join(__dirname, '..', 'config', 'tools.demo.json');
    await main();
    expect(allowlistWarned()).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// warnIfTrustProxy
// ---------------------------------------------------------------------------
describe('warnIfTrustProxy', () => {
  it('logs a JSON warn line when trustProxyHops > 0', () => {
    const calls: Array<[Record<string, unknown>, string]> = [];
    warnIfTrustProxy({ trustProxyHops: 2 }, (fields, msg) => calls.push([fields, msg]));
    expect(calls).toHaveLength(1);
    const [fields, msg] = calls[0]!;
    expect(msg).toBe(TRUST_PROXY_WARNING);
    expect(msg).toMatch(/X-Forwarded-For/);
    expect(msg).toMatch(/AUTH_FAIL_\*/);
    expect(fields).toEqual({ trustProxyHops: 2 });
  });

  it('default sink writes one warn line through the logger', () => {
    clearLogs();
    warnIfTrustProxy({ trustProxyHops: 2 });
    expect(logs()).toHaveLength(1);
    expect(logs()[0]).toMatchObject({ level: 40, msg: TRUST_PROXY_WARNING, trustProxyHops: 2 });
  });

  it('logs nothing when trustProxyHops is 0', () => {
    const calls: unknown[] = [];
    warnIfTrustProxy({ trustProxyHops: 0 }, (fields, msg) => calls.push([fields, msg]));
    expect(calls).toHaveLength(0);
  });
});
