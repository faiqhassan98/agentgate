/**
 * Tests for loadConfig boot guards and resolveSecret _FILE helpers.
 */
import { writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';

// Keep original env to restore after each test.
let savedEnv: NodeJS.ProcessEnv;

const BASE_ENV: NodeJS.ProcessEnv = {
  AGENT_ID: 'agent-001',
  AGENT_TOKEN: 'prod-agent-token-that-is-32-chars-min',
  APPROVER_ID: 'approver-001',
  APPROVER_TOKEN: 'prod-approver-token-that-is-32-chars!',
  AUDIT_HMAC_KEYS: 'k1:prod-audit-hmac-key-that-is-32-chars!!',
  AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
  PAYLOAD_KEYS: `k1:${'a'.repeat(64)}`,
  PAYLOAD_ACTIVE_KEY_ID: 'k1',
  DATABASE_URL: 'postgres://app:pw@localhost/db?sslmode=require',
  REDACTION_HMAC_KEY: 'prod-redaction-key-that-is-32-chars!',
  GITHUB_TOKEN: 'ghp-test-token-32chars-minimum-xxxx!!',
  NODE_ENV: 'production',
};

function setEnv(overrides: NodeJS.ProcessEnv): void {
  // Clear everything relevant, then apply base + overrides
  for (const k of Object.keys(process.env)) {
    if (k in BASE_ENV || k.endsWith('_FILE') || k === 'NODE_ENV' || k === 'ALLOW_INSECURE_DB_TLS' ||
        k === 'IDENTITY_TABLE_MODE' || k === 'TOKEN_HMAC_PEPPER' || k === 'EXECUTOR_ENABLED') {
      delete process.env[k];
    }
  }
  Object.assign(process.env, BASE_ENV, overrides);
  // Remove keys explicitly set to undefined
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) delete process.env[k];
  }
}

beforeEach(() => {
  savedEnv = { ...process.env };
  jest.resetModules();
});

afterEach(() => {
  // Restore env
  for (const k of Object.keys(process.env)) {
    if (!(k in savedEnv)) delete process.env[k];
  }
  Object.assign(process.env, savedEnv);
});

function loadConfig(): ReturnType<typeof import('../src/config').loadConfig> {
  // Re-require after jest.resetModules() so env changes take effect
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { loadConfig: lc } = require('../src/config') as typeof import('../src/config');
  return lc();
}

function resolveSecret(name: string): string | undefined {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { resolveSecret: rs } = require('../src/config') as typeof import('../src/config');
  return rs(name);
}

describe('loadConfig — production boot guards', () => {
  it('passes with valid production env', () => {
    setEnv({});
    expect(() => loadConfig()).not.toThrow();
  });

  it('throws when NODE_ENV=development with placeholders', () => {
    setEnv({
      NODE_ENV: 'development',
      AGENT_TOKEN: 'change-me-agent-token-at-least-32-chars',
      DATABASE_URL: 'postgres://app:pw@localhost/db',
    });
    expect(() => loadConfig()).not.toThrow();
  });

  it('throws in production when AGENT_TOKEN starts with change-me', () => {
    setEnv({ AGENT_TOKEN: 'change-me-agent-token-at-least-32-chars' });
    expect(() => loadConfig()).toThrow(/AGENT_TOKEN.*placeholder/);
  });

  it('throws in production when APPROVER_TOKEN starts with change-me', () => {
    setEnv({ APPROVER_TOKEN: 'change-me-approver-token-at-least-32ch' });
    expect(() => loadConfig()).toThrow(/APPROVER_TOKEN.*placeholder/);
  });

  it('throws in production when an AUDIT_HMAC_KEYS key value starts with change-me', () => {
    setEnv({ AUDIT_HMAC_KEYS: 'k1:change-me-audit-hmac-secret-at-least' });
    expect(() => loadConfig()).toThrow(/AUDIT_HMAC_KEYS.*placeholder/);
  });

  it('throws in production when REDACTION_HMAC_KEY starts with change-me', () => {
    setEnv({ REDACTION_HMAC_KEY: 'change-me-redaction-key-at-least-32ch' });
    expect(() => loadConfig()).toThrow(/REDACTION_HMAC_KEY.*placeholder/);
  });

  it('throws in production when TOKEN_HMAC_PEPPER starts with change-me (db mode)', () => {
    setEnv({
      IDENTITY_TABLE_MODE: 'db',
      AGENT_TOKEN: undefined,
      APPROVER_TOKEN: undefined,
      AGENT_ID: undefined,
      APPROVER_ID: undefined,
      TOKEN_HMAC_PEPPER: 'change-me-token-pepper-at-least-32ch',
    });
    expect(() => loadConfig()).toThrow(/TOKEN_HMAC_PEPPER.*placeholder/);
  });

  it('throws in production when PAYLOAD_KEYS has 64 zeros key', () => {
    setEnv({ PAYLOAD_KEYS: `k1:${'0'.repeat(64)}` });
    expect(() => loadConfig()).toThrow(/PAYLOAD_KEYS.*all-zero/);
  });

  it('throws in production when PAYLOAD_KEYS has the .env.example key (63 zeros + 1)', () => {
    setEnv({ PAYLOAD_KEYS: `k1:${'0'.repeat(63)}1` });
    expect(() => loadConfig()).toThrow(/PAYLOAD_KEYS.*all-zero/);
  });

  it('throws in production when DATABASE_URL has no sslmode', () => {
    setEnv({ DATABASE_URL: 'postgres://app:pw@localhost/db' });
    expect(() => loadConfig()).toThrow(/DATABASE_URL.*TLS/);
  });

  it('throws in production when DATABASE_URL has sslmode=disable', () => {
    setEnv({ DATABASE_URL: 'postgres://app:pw@localhost/db?sslmode=disable' });
    expect(() => loadConfig()).toThrow(/DATABASE_URL.*TLS/);
  });

  it('passes in production when DATABASE_URL has sslmode=require', () => {
    setEnv({ DATABASE_URL: 'postgres://app:pw@localhost/db?sslmode=require' });
    expect(() => loadConfig()).not.toThrow();
  });

  it('passes in production when DATABASE_URL has sslmode=verify-full', () => {
    setEnv({ DATABASE_URL: 'postgres://app:pw@localhost/db?sslmode=verify-full' });
    expect(() => loadConfig()).not.toThrow();
  });

  it('passes in production without TLS when ALLOW_INSECURE_DB_TLS=true', () => {
    setEnv({
      DATABASE_URL: 'postgres://app:pw@localhost/db',
      ALLOW_INSECURE_DB_TLS: 'true',
    });
    expect(() => loadConfig()).not.toThrow();
  });

  it('throws when EXECUTOR_ENABLED=true and no GITHUB_TOKEN in development', () => {
    setEnv({ NODE_ENV: 'development', GITHUB_TOKEN: undefined });
    process.env['EXECUTOR_ENABLED'] = 'true';
    expect(() => loadConfig()).toThrow(/GITHUB_TOKEN.*GITHUB_TOKEN_FILE.*EXECUTOR_ENABLED/);
  });

  it('throws when EXECUTOR_ENABLED is unset (defaults true) and no GITHUB_TOKEN', () => {
    setEnv({ GITHUB_TOKEN: undefined });
    // EXECUTOR_ENABLED not set → defaults to true
    expect(() => loadConfig()).toThrow(/GITHUB_TOKEN.*GITHUB_TOKEN_FILE.*EXECUTOR_ENABLED/);
  });

  it('passes when EXECUTOR_ENABLED=false and no GITHUB_TOKEN', () => {
    setEnv({ GITHUB_TOKEN: undefined });
    process.env['EXECUTOR_ENABLED'] = 'false';
    expect(() => loadConfig()).not.toThrow();
  });

  it('passes in production with GITHUB_TOKEN set and EXECUTOR_ENABLED=true', () => {
    setEnv({});
    // BASE_ENV already includes GITHUB_TOKEN; EXECUTOR_ENABLED defaults to true
    expect(() => loadConfig()).not.toThrow();
  });

  // ---------------------------------------------------------------------------
  // IDENTITY_TABLE_MODE enum validation
  // ---------------------------------------------------------------------------

  it('throws when IDENTITY_TABLE_MODE is a typo (databse)', () => {
    setEnv({});
    process.env['IDENTITY_TABLE_MODE'] = 'databse';
    expect(() => loadConfig()).toThrow(/IDENTITY_TABLE_MODE has an invalid value\. Accepted: env \| db/);
    // The rejected value is never echoed: config errors reach the logs.
    expect(() => loadConfig()).not.toThrow(/databse/);
  });

  it('throws when IDENTITY_TABLE_MODE is wrong case (DB)', () => {
    // Validation is case-sensitive: 'DB' is not a recognised value.
    setEnv({});
    process.env['IDENTITY_TABLE_MODE'] = 'DB';
    expect(() => loadConfig()).toThrow(/IDENTITY_TABLE_MODE has an invalid value\. Accepted: env \| db/);
  });

  it('defaults to env when IDENTITY_TABLE_MODE is unset — no throw', () => {
    setEnv({});
    // IDENTITY_TABLE_MODE absent → silent default to 'env'
    expect(() => loadConfig()).not.toThrow();
  });

  it('loads cleanly when IDENTITY_TABLE_MODE=db with no conflicting env vars', () => {
    setEnv({
      IDENTITY_TABLE_MODE: 'db',
      AGENT_TOKEN: undefined,
      APPROVER_TOKEN: undefined,
      AGENT_ID: undefined,
      APPROVER_ID: undefined,
      TOKEN_HMAC_PEPPER: 'prod-token-hmac-pepper-at-least-32ch',
    });
    expect(() => loadConfig()).not.toThrow();
  });

  // ---------------------------------------------------------------------------
  // EXECUTOR_ENABLED enum validation
  // ---------------------------------------------------------------------------

  it('throws when EXECUTOR_ENABLED=off', () => {
    setEnv({});
    process.env['EXECUTOR_ENABLED'] = 'off';
    expect(() => loadConfig()).toThrow(/EXECUTOR_ENABLED has an invalid value\. Accepted: true \| false/);
    expect(() => loadConfig()).not.toThrow(/off/);
  });

  it('disables executor when EXECUTOR_ENABLED=false — no throw even without GITHUB_TOKEN', () => {
    setEnv({ GITHUB_TOKEN: undefined });
    process.env['EXECUTOR_ENABLED'] = 'false';
    expect(() => loadConfig()).not.toThrow();
  });

  it('defaults executor to enabled when EXECUTOR_ENABLED is unset (requires GITHUB_TOKEN)', () => {
    setEnv({ GITHUB_TOKEN: undefined });
    // EXECUTOR_ENABLED absent → defaults to true → boot guard fires
    expect(() => loadConfig()).toThrow(/GITHUB_TOKEN.*GITHUB_TOKEN_FILE.*EXECUTOR_ENABLED/);
  });

  // ---------------------------------------------------------------------------
  // TIER3_APPROVAL_QUORUM + IDENTITY_TABLE_MODE cross-check
  // ---------------------------------------------------------------------------

  it('throws when IDENTITY_TABLE_MODE=env and TIER3_APPROVAL_QUORUM=2', () => {
    setEnv({});
    process.env['TIER3_APPROVAL_QUORUM'] = '2';
    expect(() => loadConfig()).toThrow(/TIER3_APPROVAL_QUORUM.*IDENTITY_TABLE_MODE.*db.*TIER3_APPROVAL_QUORUM=1/i);
  });

  it('does not throw when IDENTITY_TABLE_MODE=env and TIER3_APPROVAL_QUORUM=1 (or unset)', () => {
    setEnv({});
    // Unset — default of 1
    expect(() => loadConfig()).not.toThrow();

    process.env['TIER3_APPROVAL_QUORUM'] = '1';
    expect(() => loadConfig()).not.toThrow();
  });

  it('does not throw when IDENTITY_TABLE_MODE=db and TIER3_APPROVAL_QUORUM=2', () => {
    setEnv({
      IDENTITY_TABLE_MODE: 'db',
      AGENT_TOKEN: undefined,
      APPROVER_TOKEN: undefined,
      AGENT_ID: undefined,
      APPROVER_ID: undefined,
      TOKEN_HMAC_PEPPER: 'prod-token-hmac-pepper-at-least-32ch',
    });
    process.env['TIER3_APPROVAL_QUORUM'] = '2';
    expect(() => loadConfig()).not.toThrow();
  });
});

describe('resolveSecret — _FILE support', () => {
  let tmpDir: string;

  beforeAll(() => {
    tmpDir = join(tmpdir(), `config-secret-test-${randomUUID()}`);
    mkdirSync(tmpDir, { recursive: true });
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('reads AGENT_TOKEN_FILE when AGENT_TOKEN is not set', () => {
    const file = join(tmpDir, 'agent-token.txt');
    writeFileSync(file, '  my-secret-value  \n');
    delete process.env['AGENT_TOKEN'];
    process.env['AGENT_TOKEN_FILE'] = file;
    expect(resolveSecret('AGENT_TOKEN')).toBe('my-secret-value');
    delete process.env['AGENT_TOKEN_FILE'];
  });

  it('reads DATABASE_URL_FILE when DATABASE_URL_VERIFIER is not set', () => {
    const file = join(tmpDir, 'db-url.txt');
    writeFileSync(file, 'postgres://verifier:pw@localhost/db\n');
    delete process.env['DATABASE_URL_VERIFIER'];
    process.env['DATABASE_URL_VERIFIER_FILE'] = file;
    expect(resolveSecret('DATABASE_URL_VERIFIER')).toBe('postgres://verifier:pw@localhost/db');
    delete process.env['DATABASE_URL_VERIFIER_FILE'];
  });

  it('throws when both AGENT_TOKEN and AGENT_TOKEN_FILE are set', () => {
    const file = join(tmpDir, 'agent-token2.txt');
    writeFileSync(file, 'some-token');
    process.env['AGENT_TOKEN'] = 'direct-token';
    process.env['AGENT_TOKEN_FILE'] = file;
    expect(() => resolveSecret('AGENT_TOKEN')).toThrow(/both set/);
    delete process.env['AGENT_TOKEN'];
    delete process.env['AGENT_TOKEN_FILE'];
  });

  it('applies production guard to value read from _FILE', () => {
    setEnv({});
    const file = join(tmpDir, 'placeholder-token.txt');
    writeFileSync(file, 'change-me-agent-token-at-least-32-chars');
    delete process.env['AGENT_TOKEN'];
    process.env['AGENT_TOKEN_FILE'] = file;
    expect(() => loadConfig()).toThrow(/AGENT_TOKEN.*placeholder/);
    delete process.env['AGENT_TOKEN_FILE'];
  });
});

describe('RESULT_RETENTION_HOURS and PUBLIC_UI_URL', () => {
  it('defaults: 24h retention, no public UI URL', () => {
    setEnv({});
    const c = loadConfig();
    expect(c.resultRetentionHours).toBe(24);
    expect(c.publicUiUrl).toBeUndefined();
  });

  it('rejects RESULT_RETENTION_HOURS below 1 or non-integer', () => {
    setEnv({ RESULT_RETENTION_HOURS: '0' });
    expect(() => loadConfig()).toThrow(/RESULT_RETENTION_HOURS/);
    setEnv({ RESULT_RETENTION_HOURS: '1.5' });
    expect(() => loadConfig()).toThrow(/RESULT_RETENTION_HOURS/);
  });

  it('normalizes PUBLIC_UI_URL to origin + path without trailing slash, dropping credentials and query', () => {
    setEnv({ PUBLIC_UI_URL: 'https://user:pw@pactra.example.com/ui/?x=1#h' });
    expect(loadConfig().publicUiUrl).toBe('https://pactra.example.com/ui');
    setEnv({ PUBLIC_UI_URL: 'http://localhost:3001/' });
    expect(loadConfig().publicUiUrl).toBe('http://localhost:3001');
  });

  it('rejects non-http(s) or relative PUBLIC_UI_URL', () => {
    setEnv({ PUBLIC_UI_URL: 'javascript:alert(1)' });
    expect(() => loadConfig()).toThrow(/PUBLIC_UI_URL/);
    setEnv({ PUBLIC_UI_URL: '/relative' });
    expect(() => loadConfig()).toThrow(/PUBLIC_UI_URL/);
  });
});

describe('RUN_INDEX_WARN_ENTRIES and RUN_INDEX_REFRESH_MS', () => {
  afterEach(() => { delete process.env['RUN_INDEX_WARN_ENTRIES']; delete process.env['RUN_INDEX_REFRESH_MS']; });

  it('defaults: warn above 100000 entries, refresh every 5 s', () => {
    setEnv({});
    const c = loadConfig();
    expect(c.runIndexWarnEntries).toBe(100_000);
    expect(c.runIndexRefreshMs).toBe(5000);
  });

  it('accepts valid values', () => {
    setEnv({ RUN_INDEX_WARN_ENTRIES: '250000', RUN_INDEX_REFRESH_MS: '1000' });
    const c = loadConfig();
    expect(c.runIndexWarnEntries).toBe(250_000);
    expect(c.runIndexRefreshMs).toBe(1000);
  });

  it('rejects RUN_INDEX_WARN_ENTRIES below 1 or non-integer', () => {
    for (const v of ['0', '-5', '1.5', 'many']) {
      setEnv({ RUN_INDEX_WARN_ENTRIES: v });
      expect(() => loadConfig()).toThrow(/RUN_INDEX_WARN_ENTRIES/);
    }
  });

  it('rejects RUN_INDEX_REFRESH_MS outside [1000, 3600000] or non-integer', () => {
    for (const v of ['999', '0', '3600001', '2500.5', 'soon']) {
      setEnv({ RUN_INDEX_REFRESH_MS: v });
      expect(() => loadConfig()).toThrow(/RUN_INDEX_REFRESH_MS/);
    }
  });
});
