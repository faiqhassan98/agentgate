import request from 'supertest';
import express from 'express';
import type { Pool } from 'pg';
import { loadConfig, GatewayConfig } from '../src/config';
import { authenticate, requireRole } from '../src/auth/middleware';
import { EnvTokenIdentityProvider } from '../src/auth/identity';
import { createApp } from '../src/app';
import { ToolCatalog } from '../src/tools/registry';

// Pool is required by createApp but auth tests never hit DB-using routes.
const stubPool = {} as Pool;

// ---------------------------------------------------------------------------
// Test config (tokens exactly 32 chars, 64-hex encryption key)
// ---------------------------------------------------------------------------
const AGENT_TOKEN    = 'agent-token-that-is-32-chars-min';     // 33 chars — fine
const APPROVER_TOKEN = 'approver-token-that-is-32chars!!';     // 32 chars
const AGENT_ID       = 'agent-001';
const APPROVER_ID    = 'approver-001';
const ENC_KEY_HEX    = 'a'.repeat(64);
const AUDIT_KEY      = 'test-audit-key-that-is-32-chars!!'; // exactly 32

function makeConfig(overrides: Partial<Record<string,string>> = {}): GatewayConfig {
  const env: Record<string,string> = {
    AGENT_ID, AGENT_TOKEN, APPROVER_ID, APPROVER_TOKEN,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${ENC_KEY_HEX}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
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
});

// ---------------------------------------------------------------------------
// authenticate middleware
// ---------------------------------------------------------------------------
describe('authenticate middleware', () => {
  let app: express.Application;
  let cfg: GatewayConfig;

  beforeAll(() => {
    cfg = makeConfig();
    app = createApp(cfg, stubPool, new ToolCatalog());
    // Protected test route
    app.get('/test', (_req, res) => res.json({ actorId: _req.identity.actorId, role: _req.identity.role }));
  });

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
