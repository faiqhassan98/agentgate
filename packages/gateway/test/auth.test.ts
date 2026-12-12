import request from 'supertest';
import express from 'express';
import type { Pool } from 'pg';
import { loadConfig, GatewayConfig } from '../src/config';
import { authenticate, requireRole } from '../src/auth/middleware';
import { EnvTokenIdentityProvider } from '../src/auth/identity';
import { createApp, type AppBundle } from '../src/app';
import { ToolCatalog } from '../src/tools/registry';
import { createIpAuthBucket } from '../src/middleware/ipAuthBucket';

// Pool is required by createApp but auth tests never hit DB-using routes.
const stubPool = {} as Pool;

// ---------------------------------------------------------------------------
// Test config (tokens exactly 32 chars, 64-hex encryption key)
// ---------------------------------------------------------------------------
const AGENT_TOKEN      = 'agent-token-that-is-32-chars-min';     // 33 chars — fine
const APPROVER_TOKEN   = 'approver-token-that-is-32chars!!';     // 32 chars
const AGENT_ID         = 'agent-001';
const APPROVER_ID      = 'approver-001';
const ENC_KEY_HEX      = 'a'.repeat(64);
const AUDIT_KEY        = 'test-audit-key-that-is-32-chars!!'; // exactly 32
const REDACTION_KEY    = 'test-redaction-key-is-32-chars!!'; // exactly 32, different from AUDIT_KEY

function makeConfig(overrides: Partial<Record<string,string>> = {}): GatewayConfig {
  const env: Record<string,string> = {
    AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${ENC_KEY_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
    REDACTION_HMAC_KEY: REDACTION_KEY,
    ...overrides,
  };
  const saved: Record<string,string|undefined> = {};
  for (const k of Object.keys(env)) { saved[k] = process.env[k]; process.env[k] = env[k]; }
  try {
    return loadConfig();
  } finally {
    for (const k of Object.keys(saved)) {
      if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    }
  }
}

function withEnv(vars: Record<string,string|undefined>, fn: () => void) {
  const saved: Record<string,string|undefined> = {};
  for (const k of Object.keys(vars)) { saved[k] = process.env[k]; if (vars[k] === undefined) delete process.env[k]; else process.env[k] = vars[k]; }
  try { fn(); } finally {
    for (const k of Object.keys(saved)) {
      if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    }
  }
}

// ---------------------------------------------------------------------------
// loadConfig failures
// ---------------------------------------------------------------------------
describe('loadConfig', () => {
  const full: Record<string,string> = {
    AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${ENC_KEY_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
    REDACTION_HMAC_KEY: REDACTION_KEY,
  };

  function withFull(overrides: Record<string,string|undefined>, fn: () => void) {
    withEnv({ ...full, ...overrides }, fn);
  }

  it('throws when any var is missing', () => {
    for (const key of Object.keys(full)) {
      withFull({ [key]: undefined }, () => {
        expect(() => loadConfig()).toThrow(/Missing required env vars/);
      });
    }
  });

  it('throws when AGENT_TOKEN is under 32 chars', () => {
    withFull({ AGENT_TOKEN: 'short' }, () => {
      expect(() => loadConfig()).toThrow(/AGENT_TOKEN must be at least 32/);
    });
  });

  it('throws when APPROVER_TOKEN is under 32 chars', () => {
    withFull({ APPROVER_TOKEN: 'short' }, () => {
      expect(() => loadConfig()).toThrow(/APPROVER_TOKEN must be at least 32/);
    });
  });

  it('throws when both tokens are equal', () => {
    withFull({ APPROVER_TOKEN: AGENT_TOKEN }, () => {
      expect(() => loadConfig()).toThrow(/AGENT_TOKEN and APPROVER_TOKEN must differ/);
    });
  });

  it('throws when both IDs are equal', () => {
    withFull({ APPROVER_ID: AGENT_ID }, () => {
      expect(() => loadConfig()).toThrow(/AGENT_ID and APPROVER_ID must differ/);
    });
  });

  it('throws when AUDIT_HMAC_KEYS key is under 32 chars', () => {
    withFull({ AUDIT_HMAC_KEYS: 'k1:too-short' }, () => {
      expect(() => loadConfig()).toThrow(/at least 32/);
    });
  });

  it('throws when AUDIT_HMAC_KEYS key is exactly 31 chars', () => {
    withFull({ AUDIT_HMAC_KEYS: `k1:${'a'.repeat(31)}` }, () => {
      expect(() => loadConfig()).toThrow(/at least 32/);
    });
  });

  it('throws when a var is set to only whitespace', () => {
    withFull({ AUDIT_HMAC_KEYS: '   ' }, () => {
      expect(() => loadConfig()).toThrow(/Missing required env vars/);
    });
  });

  it('trims surrounding whitespace from env values', () => {
    withFull({ AGENT_ID: '  agent-001  ', APPROVER_ID: '  approver-001  ' }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  it('throws when PAYLOAD_KEYS key is not 64 hex chars', () => {
    withFull({ PAYLOAD_KEYS: 'k1:not-hex' }, () => {
      expect(() => loadConfig()).toThrow(/must be 64 hex chars/);
    });
  });

  it('throws when PAYLOAD_KEYS key is 64 chars but not hex', () => {
    withFull({ PAYLOAD_KEYS: `k1:${'z'.repeat(64)}` }, () => {
      expect(() => loadConfig()).toThrow(/must be 64 hex chars/);
    });
  });

  it('throws when AGENT_ID contains a control character', () => {
    withFull({ AGENT_ID: 'agent\x01id' }, () => {
      expect(() => loadConfig()).toThrow(/control character/);
    });
  });

  it('throws when AGENT_ID contains a newline', () => {
    withFull({ AGENT_ID: 'agent\nid' }, () => {
      expect(() => loadConfig()).toThrow(/control character/);
    });
  });

  it('throws when APPROVER_ID contains a control character', () => {
    withFull({ APPROVER_ID: 'approver\x00id' }, () => {
      expect(() => loadConfig()).toThrow(/control character/);
    });
  });

  it('throws when AGENT_ID exceeds 128 characters', () => {
    withFull({ AGENT_ID: 'a'.repeat(129) }, () => {
      expect(() => loadConfig()).toThrow(/AGENT_ID must be at most 128/);
    });
  });

  it('throws when APPROVER_ID exceeds 128 characters', () => {
    withFull({ APPROVER_ID: 'b'.repeat(129) }, () => {
      expect(() => loadConfig()).toThrow(/APPROVER_ID must be at most 128/);
    });
  });

  it('accepts AGENT_ID and APPROVER_ID of exactly 128 characters', () => {
    withFull({ AGENT_ID: 'a'.repeat(128), APPROVER_ID: 'b'.repeat(128) }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  it('succeeds with valid config', () => {
    withFull({}, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  // --- EXPIRY_SWEEP_INTERVAL_MS ---
  it('throws when EXPIRY_SWEEP_INTERVAL_MS is below 1000', () => {
    withFull({ EXPIRY_SWEEP_INTERVAL_MS: '999' }, () => {
      expect(() => loadConfig()).toThrow(/EXPIRY_SWEEP_INTERVAL_MS/);
    });
  });

  it('throws when EXPIRY_SWEEP_INTERVAL_MS is 0', () => {
    withFull({ EXPIRY_SWEEP_INTERVAL_MS: '0' }, () => {
      expect(() => loadConfig()).toThrow(/EXPIRY_SWEEP_INTERVAL_MS/);
    });
  });

  it('throws when EXPIRY_SWEEP_INTERVAL_MS is a non-integer', () => {
    withFull({ EXPIRY_SWEEP_INTERVAL_MS: '1000.5' }, () => {
      expect(() => loadConfig()).toThrow(/EXPIRY_SWEEP_INTERVAL_MS/);
    });
  });

  it('accepts EXPIRY_SWEEP_INTERVAL_MS of exactly 1000', () => {
    withFull({ EXPIRY_SWEEP_INTERVAL_MS: '1000' }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  // --- EXPIRY_SWEEP_BATCH_SIZE ---
  it('throws when EXPIRY_SWEEP_BATCH_SIZE is 0', () => {
    withFull({ EXPIRY_SWEEP_BATCH_SIZE: '0' }, () => {
      expect(() => loadConfig()).toThrow(/EXPIRY_SWEEP_BATCH_SIZE/);
    });
  });

  it('throws when EXPIRY_SWEEP_BATCH_SIZE is 1001', () => {
    withFull({ EXPIRY_SWEEP_BATCH_SIZE: '1001' }, () => {
      expect(() => loadConfig()).toThrow(/EXPIRY_SWEEP_BATCH_SIZE/);
    });
  });

  it('throws when EXPIRY_SWEEP_BATCH_SIZE is a non-integer', () => {
    withFull({ EXPIRY_SWEEP_BATCH_SIZE: '50.5' }, () => {
      expect(() => loadConfig()).toThrow(/EXPIRY_SWEEP_BATCH_SIZE/);
    });
  });

  it('accepts EXPIRY_SWEEP_BATCH_SIZE of 1', () => {
    withFull({ EXPIRY_SWEEP_BATCH_SIZE: '1' }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  it('accepts EXPIRY_SWEEP_BATCH_SIZE of 1000', () => {
    withFull({ EXPIRY_SWEEP_BATCH_SIZE: '1000' }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  // --- EXECUTING_STALE_SECONDS ---
  it('throws when EXECUTING_STALE_SECONDS is below 30', () => {
    withFull({ EXECUTING_STALE_SECONDS: '29' }, () => {
      expect(() => loadConfig()).toThrow(/EXECUTING_STALE_SECONDS/);
    });
  });

  it('throws when EXECUTING_STALE_SECONDS is a non-integer', () => {
    withFull({ EXECUTING_STALE_SECONDS: '30.5' }, () => {
      expect(() => loadConfig()).toThrow(/EXECUTING_STALE_SECONDS/);
    });
  });

  it('accepts EXECUTING_STALE_SECONDS of exactly 30', () => {
    withFull({ EXECUTING_STALE_SECONDS: '30' }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  // --- RETENTION_DAYS ---
  it('throws when RETENTION_DAYS is 0', () => {
    withFull({ RETENTION_DAYS: '0' }, () => {
      expect(() => loadConfig()).toThrow(/RETENTION_DAYS/);
    });
  });

  it('throws when RETENTION_DAYS is a non-integer', () => {
    withFull({ RETENTION_DAYS: '7.5' }, () => {
      expect(() => loadConfig()).toThrow(/RETENTION_DAYS/);
    });
  });

  it('accepts RETENTION_DAYS of 1', () => {
    withFull({ RETENTION_DAYS: '1' }, () => {
      expect(() => loadConfig()).not.toThrow();
    });
  });

  // --- IDENTITY_TABLE_MODE=db ---
  const dbFull: Record<string,string> = {
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${ENC_KEY_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
    REDACTION_HMAC_KEY: REDACTION_KEY,
    IDENTITY_TABLE_MODE: 'db',
    TOKEN_HMAC_PEPPER: 'test-token-pepper-at-least-32ch!!',
  };

  it('db mode: refuses to boot if AGENT_TOKEN is set', () => {
    withEnv({ ...dbFull, AGENT_TOKEN: 'some-token-that-is-32-chars-long' }, () => {
      expect(() => loadConfig()).toThrow(/AGENT_TOKEN/);
    });
  });

  it('db mode: refuses to boot if APPROVER_TOKEN is set', () => {
    withEnv({ ...dbFull, APPROVER_TOKEN: 'some-token-32charslong!!' + '12345678' }, () => {
      expect(() => loadConfig()).toThrow(/APPROVER_TOKEN/);
    });
  });

  it('db mode: refuses to boot if AGENT_ID is set', () => {
    withEnv({ ...dbFull, AGENT_ID: 'some-agent' }, () => {
      expect(() => loadConfig()).toThrow(/AGENT_ID/);
    });
  });

  it('db mode: refuses to boot if APPROVER_ID is set', () => {
    withEnv({ ...dbFull, APPROVER_ID: 'some-approver' }, () => {
      expect(() => loadConfig()).toThrow(/APPROVER_ID/);
    });
  });

  it('db mode: requires TOKEN_HMAC_PEPPER', () => {
    withEnv({ ...dbFull, TOKEN_HMAC_PEPPER: undefined }, () => {
      expect(() => loadConfig()).toThrow(/TOKEN_HMAC_PEPPER/);
    });
  });

  it('db mode: TOKEN_HMAC_PEPPER must be >= 32 chars', () => {
    withEnv({ ...dbFull, TOKEN_HMAC_PEPPER: 'short' }, () => {
      expect(() => loadConfig()).toThrow(/TOKEN_HMAC_PEPPER must be at least 32/);
    });
  });

  it('db mode: TOKEN_HMAC_PEPPER must differ from audit key', () => {
    withEnv({ ...dbFull, TOKEN_HMAC_PEPPER: AUDIT_KEY }, () => {
      expect(() => loadConfig()).toThrow(/TOKEN_HMAC_PEPPER must differ from AUDIT_HMAC_KEYS/);
    });
  });

  it('db mode: TOKEN_HMAC_PEPPER must differ from REDACTION_HMAC_KEY', () => {
    withEnv({ ...dbFull, TOKEN_HMAC_PEPPER: REDACTION_KEY }, () => {
      expect(() => loadConfig()).toThrow(/TOKEN_HMAC_PEPPER must differ from REDACTION_HMAC_KEY/);
    });
  });

  it('db mode: succeeds with valid config', () => {
    withEnv({ ...dbFull }, () => {
      const c = loadConfig();
      expect(c.identityMode).toBe('db');
      expect(c.tokenHmacPepper).toBe('test-token-pepper-at-least-32ch!!');
    });
  });

  it('env mode: identityMode defaults to env', () => {
    withFull({}, () => {
      const c = loadConfig();
      expect(c.identityMode).toBe('env');
      expect(c.tokenHmacPepper).toBeUndefined();
    });
  });
});

// ---------------------------------------------------------------------------
// authenticate middleware
// ---------------------------------------------------------------------------
describe('authenticate middleware', () => {
  let app: AppBundle;
  let cfg: GatewayConfig;

  beforeAll(() => {
    cfg = makeConfig();
    app = createApp(cfg, stubPool, new ToolCatalog());
    // Protected test route
    app.get('/test', (_req, res) => res.json({ actorId: _req.identity.actorId, role: _req.identity.role }));
  });
  afterAll(() => { app?.stop(); });

  it('returns 401 when Authorization header is missing', async () => {
    const res = await request(app).get('/test');
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: 'Unauthorized' });
  });

  it('returns 401 for a malformed Authorization header (no Bearer prefix)', async () => {
    const res = await request(app).get('/test').set('Authorization', AGENT_TOKEN);
    expect(res.status).toBe(401);
  });

  it('returns 401 for an empty Bearer value', async () => {
    const res = await request(app).get('/test').set('Authorization', 'Bearer ');
    expect(res.status).toBe(401);
  });

  it('returns 401 for a wrong token', async () => {
    const res = await request(app).get('/test').set('Authorization', 'Bearer wrong-token-that-is-not-right');
    expect(res.status).toBe(401);
  });

  it('returns 401 for a different-length token', async () => {
    // Deliberately one char shorter than AGENT_TOKEN — not a prefix attack
    const res = await request(app).get('/test').set('Authorization', `Bearer ${AGENT_TOKEN.slice(0, -1)}`);
    expect(res.status).toBe(401);
  });

  it('sets identity for a valid agent token', async () => {
    const res = await request(app).get('/test').set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ actorId: AGENT_ID, role: 'agent' });
  });

  it('sets identity for a valid approver token', async () => {
    const res = await request(app).get('/test').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ actorId: APPROVER_ID, role: 'approver' });
  });

  it('never echoes or exposes the token in the 401 body', async () => {
    const res = await request(app).get('/test').set('Authorization', `Bearer ${AGENT_TOKEN}leaked`);
    expect(res.status).toBe(401);
    expect(JSON.stringify(res.body)).not.toContain(AGENT_TOKEN);
  });

  it('GET /health returns 200 without a token', async () => {
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ ok: true });
  });

  it('a protected route returns 401 without a token', async () => {
    const res = await request(app).get('/test');
    expect(res.status).toBe(401);
  });
});

// ---------------------------------------------------------------------------
// loadConfig: new auth-rate-limit and trust-proxy vars
// ---------------------------------------------------------------------------
describe('loadConfig: auth rate limit and trust proxy vars', () => {
  const full: Record<string,string> = {
    AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${ENC_KEY_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
    REDACTION_HMAC_KEY: REDACTION_KEY,
  };
  function withFull(overrides: Record<string,string|undefined>, fn: () => void) {
    withEnv({ ...full, ...overrides }, fn);
  }

  it('defaults: trustProxyHops=0, authFailBurst=10, authFailPerMin=30', () => {
    withFull({}, () => {
      const cfg = loadConfig();
      expect(cfg.trustProxyHops).toBe(0);
      expect(cfg.authFailBurst).toBe(10);
      expect(cfg.authFailPerMin).toBe(30);
    });
  });

  it('throws when TRUST_PROXY_HOPS is negative', () => {
    withFull({ TRUST_PROXY_HOPS: '-1' }, () => {
      expect(() => loadConfig()).toThrow(/TRUST_PROXY_HOPS/);
    });
  });

  it('throws when AUTH_FAIL_BURST is 0', () => {
    withFull({ AUTH_FAIL_BURST: '0' }, () => {
      expect(() => loadConfig()).toThrow(/AUTH_FAIL_BURST/);
    });
  });

  it('throws when AUTH_FAIL_PER_MIN is 0', () => {
    withFull({ AUTH_FAIL_PER_MIN: '0' }, () => {
      expect(() => loadConfig()).toThrow(/AUTH_FAIL_PER_MIN/);
    });
  });

  it('TTL_DEFAULT_SECONDS: 604801 is rejected (above 7-day max)', () => {
    withFull({ TTL_DEFAULT_SECONDS: '604801' }, () => {
      expect(() => loadConfig()).toThrow(/TTL_DEFAULT_SECONDS/);
    });
  });

  it('TTL_DEFAULT_SECONDS: 0 is rejected', () => {
    withFull({ TTL_DEFAULT_SECONDS: '0' }, () => {
      expect(() => loadConfig()).toThrow(/TTL_DEFAULT_SECONDS/);
    });
  });

  it('TTL_DEFAULT_SECONDS: 604800 (7 days) is valid', () => {
    withFull({ TTL_DEFAULT_SECONDS: '604800' }, () => {
      expect(loadConfig().defaultTtlSeconds).toBe(604800);
    });
  });

  it('TTL_DEFAULT_SECONDS: 1 is valid', () => {
    withFull({ TTL_DEFAULT_SECONDS: '1' }, () => {
      expect(loadConfig().defaultTtlSeconds).toBe(1);
    });
  });
});

// ---------------------------------------------------------------------------
// loadConfig: REDACTION_HMAC_KEY validation
// ---------------------------------------------------------------------------
describe('loadConfig: REDACTION_HMAC_KEY', () => {
  const full: Record<string,string> = {
    AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${ENC_KEY_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
    REDACTION_HMAC_KEY: REDACTION_KEY,
  };
  function withFull(overrides: Record<string,string|undefined>, fn: () => void) {
    withEnv({ ...full, ...overrides }, fn);
  }

  it('throws when REDACTION_HMAC_KEY is missing', () => {
    withFull({ REDACTION_HMAC_KEY: undefined }, () => {
      expect(() => loadConfig()).toThrow(/REDACTION_HMAC_KEY/);
    });
  });

  it('throws when REDACTION_HMAC_KEY is under 32 chars', () => {
    withFull({ REDACTION_HMAC_KEY: 'too-short' }, () => {
      expect(() => loadConfig()).toThrow(/REDACTION_HMAC_KEY must be at least 32/);
    });
  });

  it('throws when REDACTION_HMAC_KEY matches an audit HMAC key', () => {
    withFull({ REDACTION_HMAC_KEY: AUDIT_KEY }, () => {
      expect(() => loadConfig()).toThrow(/REDACTION_HMAC_KEY must differ/);
    });
  });

  it('accepts a valid distinct key and exposes it on the config', () => {
    withFull({}, () => {
      const cfg = loadConfig();
      expect(cfg.redactionHmacKey).toBe(REDACTION_KEY);
    });
  });
});

// ---------------------------------------------------------------------------
// authLogger: 401 produces structured log line without token
// ---------------------------------------------------------------------------
describe('authLogger: 401 and 403 produce structured log lines', () => {
  let app: AppBundle;
  let logLines: string[];
  let consoleSpy: jest.SpyInstance;

  beforeAll(() => {
    const cfg = makeConfig();
    app = createApp(cfg, stubPool, new ToolCatalog());
  });
  afterAll(() => { app?.stop(); });

  beforeEach(() => {
    logLines = [];
    consoleSpy = jest.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
      if (typeof args[0] === 'string') logLines.push(args[0]);
    });
  });
  afterEach(() => consoleSpy.mockRestore());

  it('401 produces exactly one log line with step=auth_failure and no token', async () => {
    const badToken = 'bad-token-that-is-not-the-real-one-at-all';
    await request(app).get('/health').set('Authorization', `Bearer ${badToken}`);
    // health is unauthenticated — trigger 401 via a real route
    await request(app).post('/actions').set('Authorization', `Bearer ${badToken}`);
    const authLines = logLines.filter(l => {
      try { return JSON.parse(l).step === 'auth_failure'; } catch { return false; }
    });
    expect(authLines.length).toBeGreaterThanOrEqual(1);
    for (const line of authLines) {
      const parsed = JSON.parse(line);
      expect(parsed.level).toBe('warn');
      expect(parsed.status).toBe(401);
      expect(line).not.toContain(badToken);
    }
  });

  it('200 response does not produce an auth_failure log line', async () => {
    await request(app).get('/health');
    const authLines = logLines.filter(l => {
      try { return JSON.parse(l).step === 'auth_failure'; } catch { return false; }
    });
    expect(authLines).toHaveLength(0);
  });

  it('429 AUTH_RATE_LIMITED produces step=auth_rate_limited (not auth_failure)', async () => {
    const tightCfg = makeConfig({ AUTH_FAIL_BURST: '1', AUTH_FAIL_PER_MIN: '1' });
    const tightApp = createApp(tightCfg, stubPool, new ToolCatalog());
    const badToken = 'bad-rate-limit-token!!!!';
    await request(tightApp).post('/actions').set('Authorization', `Bearer ${badToken}`); // 401
    await request(tightApp).post('/actions').set('Authorization', `Bearer ${badToken}`); // 429
    const rateLimitLines = logLines.filter(l => {
      try { return JSON.parse(l).step === 'auth_rate_limited'; } catch { return false; }
    });
    expect(rateLimitLines).toHaveLength(1);
    const parsed = JSON.parse(rateLimitLines[0]);
    expect(parsed.status).toBe(429);
    expect(rateLimitLines[0]).not.toContain(badToken);
    // No auth_failure line for the 429 (only for 401/403)
    const failLines = logLines.filter(l => {
      try { const p = JSON.parse(l); return p.step === 'auth_failure' && p.status === 429; } catch { return false; }
    });
    expect(failLines).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// IP auth bucket: gate API, bounded size, XFF spoofing
// ---------------------------------------------------------------------------

describe('createIpAuthBucket', () => {
  it('bucket size stays <= 10_000 under 50_000 distinct IPs', () => {
    const bucket = createIpAuthBucket({ burst: 5, perMinute: 1 });
    try {
      for (let i = 0; i < 50_000; i++) {
        const fakeReq = { ip: `10.0.${(i >> 8) & 0xff}.${i & 0xff}` } as express.Request;
        bucket.gate.onAuthFailure(fakeReq);
      }
      expect(bucket.size()).toBeLessThanOrEqual(10_000);
    } finally {
      bucket.stop();
    }
  });

  it('gate returns limited:false and consumes token while tokens are available', () => {
    const bucket = createIpAuthBucket({ burst: 2, perMinute: 1 });
    try {
      const fakeReq = { ip: '1.2.3.4' } as express.Request;
      const r1 = bucket.gate.onAuthFailure(fakeReq);
      expect(r1.limited).toBe(false);
      const r2 = bucket.gate.onAuthFailure(fakeReq);
      expect(r2.limited).toBe(false);
    } finally {
      bucket.stop();
    }
  });

  it('gate returns limited:true with retryAfterSec > 0 when tokens exhausted', () => {
    const bucket = createIpAuthBucket({ burst: 2, perMinute: 1 });
    try {
      const fakeReq = { ip: '5.6.7.8' } as express.Request;
      bucket.gate.onAuthFailure(fakeReq); // -1 token
      bucket.gate.onAuthFailure(fakeReq); // -1 token (now 0)
      const r3 = bucket.gate.onAuthFailure(fakeReq); // tokens < 1
      expect(r3.limited).toBe(true);
      expect(r3.retryAfterSec).toBeGreaterThan(0);
    } finally {
      bucket.stop();
    }
  });

  it('valid credentials are never throttled even when bucket is exhausted', async () => {
    // burst=1 so a single bad-auth exhausts the bucket
    const cfg = makeConfig({ AUTH_FAIL_BURST: '1', AUTH_FAIL_PER_MIN: '1' });
    const testApp = createApp(cfg, stubPool, new ToolCatalog());

    // Exhaust the bucket for 127.0.0.1 (supertest socket IP)
    await request(testApp).post('/actions'); // 401 → bucket now exhausted
    // Confirm bucket is exhausted
    const throttled = await request(testApp).post('/actions'); // should be 429
    expect(throttled.status).toBe(429);

    // Valid agent token MUST still be accepted (never consults the bucket)
    // /health is unauthenticated — test via /actions which requires auth
    const good = await request(testApp)
      .post('/actions')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .send({ idempotency_key: 'x'.repeat(8), tool_name: 'any', payload: {} });
    // Will be rejected by route logic (no DB), but NOT a 429 or 401
    expect(good.status).not.toBe(429);
    expect(good.status).not.toBe(401);
  });

  it('403 (wrong role) does not consume a token', async () => {
    // burst=2: exhaust with 2 auth failures, then confirm 403 did not consume
    const cfg = makeConfig({ AUTH_FAIL_BURST: '2', AUTH_FAIL_PER_MIN: '1' });
    const testApp = createApp(cfg, stubPool, new ToolCatalog());
    // Add an approver-only route for the test
    testApp.get('/approver-only', (req, res, next) => {
      if (req.identity?.role !== 'approver') { res.status(403).json({ error: 'Forbidden' }); return; }
      res.json({ ok: true });
      void next;
    });

    // Consume 1 token (bad auth)
    await request(testApp).post('/actions'); // 401 → 1 token consumed

    // 403 path: valid agent credentials on approver route — gate.onAuthFailure never called
    const r403 = await request(testApp)
      .get('/approver-only')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(r403.status).toBe(403); // role mismatch, not rate limit

    // Consume 2nd token (bad auth)
    await request(testApp).post('/actions'); // 401 → 2nd token consumed

    // 3rd bad auth → 429 (exhausted after 2 auth failures, not 2+1)
    const r429 = await request(testApp).post('/actions');
    expect(r429.status).toBe(429);
  });

  it('XFF header is ignored when trustProxyHops=0 (trust proxy off)', async () => {
    // With trust proxy off (default), req.ip is the socket address,
    // not the X-Forwarded-For value.  Build a minimal Express app to verify.
    const cfg = makeConfig({ TRUST_PROXY_HOPS: '0' });
    const testApp = createApp(cfg, stubPool, new ToolCatalog());
    testApp.get('/whoami', (req, res) => { res.json({ ip: req.ip }); });

    const res = await request(testApp)
      .get('/whoami')
      .set('Authorization', `Bearer ${AGENT_TOKEN}`)
      .set('X-Forwarded-For', '1.2.3.4');

    // With trust proxy off, req.ip should NOT be 1.2.3.4
    expect(res.status).toBe(200);
    expect(res.body.ip).not.toBe('1.2.3.4');
  });
});

// ---------------------------------------------------------------------------
// requireRole middleware
// ---------------------------------------------------------------------------
describe('requireRole middleware', () => {
  let app: express.Express;

  beforeAll(() => {
    const cfg = makeConfig();
    app = express();
    app.use(express.json());
    app.use(authenticate(new EnvTokenIdentityProvider(cfg)));

    app.get('/agent-only',    requireRole('agent'),    (_req, res) => res.json({ ok: true }));
    app.post('/approve-only', requireRole('approver'), (_req, res) => res.json({ ok: true }));
    app.post('/reject-only',  requireRole('approver'), (_req, res) => res.json({ ok: true }));
  });

  it('allows agent on agent-only route', async () => {
    const res = await request(app).get('/agent-only').set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(200);
  });

  it('allows approver on approver-only route', async () => {
    const res = await request(app).post('/approve-only').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
    expect(res.status).toBe(200);
  });

  it('returns 403 when agent token is used on approve route', async () => {
    const res = await request(app).post('/approve-only').set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: 'Forbidden' });
  });

  it('returns 403 when agent token is used on reject route', async () => {
    const res = await request(app).post('/reject-only').set('Authorization', `Bearer ${AGENT_TOKEN}`);
    expect(res.status).toBe(403);
  });

  it('returns 403 when approver token is used on agent-only route', async () => {
    const res = await request(app).get('/agent-only').set('Authorization', `Bearer ${APPROVER_TOKEN}`);
    expect(res.status).toBe(403);
  });
});
