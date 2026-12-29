/**
 * Tests for the securityHeaders middleware.
 *
 * Verifies that every response carries the required hardening headers and that
 * Strict-Transport-Security is controlled exclusively by HSTS=on.
 */

import request from 'supertest';
import { logs, rawLogs, clearLogs } from './helpers/logCapture';
jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));
import type { Pool } from 'pg';
import { loadConfig, GatewayConfig } from '../src/config';
import { createApp } from '../src/app';
import { ToolCatalog } from '../src/tools/registry';

const stubPool = {} as Pool;

const BASE_ENV: Record<string, string> = {
  AGENT_ID:                  'sec-agent',
  AGENT_TOKEN:               'sec-agent-token-32-chars-min!!!!',
  APPROVER_ID:               'sec-approver',
  APPROVER_TOKEN:            'sec-approver-token-32chars!!!!!!',
  AUDIT_HMAC_KEYS:           'k1:sec-audit-hmac-key-that-is-32-chars!!',
  AUDIT_HMAC_ACTIVE_KEY_ID:  'k1',
  PAYLOAD_KEYS:              `k1:${'a'.repeat(64)}`,
  PAYLOAD_ACTIVE_KEY_ID:     'k1',
  DATABASE_URL:              'postgres://localhost/test',
  REDACTION_HMAC_KEY:        'sec-redaction-key-that-is-32chars!!',
};

function makeConfig(overrides: Record<string, string> = {}): GatewayConfig {
  const env = { ...BASE_ENV, ...overrides };
  const saved: Record<string, string | undefined> = {};
  for (const k of Object.keys(env)) { saved[k] = process.env[k]; process.env[k] = env[k]; }
  try {
    return loadConfig();
  } finally {
    for (const k of Object.keys(saved)) {
      if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    }
  }
}

describe('securityHeaders middleware', () => {
  let appDefault: ReturnType<typeof createApp>;
  let appHsts: ReturnType<typeof createApp>;

  beforeAll(() => {
    appDefault = createApp(makeConfig(), stubPool, new ToolCatalog());
    appHsts    = createApp(makeConfig({ HSTS: 'on' }), stubPool, new ToolCatalog());
  });
  afterAll(() => { appDefault?.stop(); appHsts?.stop(); });

  it('sets X-Content-Type-Options: nosniff', async () => {
    const res = await request(appDefault).get('/health');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  it('sets Cache-Control: no-store', async () => {
    const res = await request(appDefault).get('/health');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('sets Referrer-Policy: no-referrer', async () => {
    const res = await request(appDefault).get('/health');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
  });

  it('does NOT set Strict-Transport-Security when HSTS is unset', async () => {
    const res = await request(appDefault).get('/health');
    expect(res.headers['strict-transport-security']).toBeUndefined();
  });

  it('sets Strict-Transport-Security when HSTS=on', async () => {
    const res = await request(appHsts).get('/health');
    expect(res.headers['strict-transport-security']).toMatch(/max-age=/);
  });

  it('headers appear on 401 responses too', async () => {
    const res = await request(appDefault).get('/nonexistent-protected');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('WWW-Authenticate: Bearer is set on 401', async () => {
    const res = await request(appDefault).post('/actions');
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toBe('Bearer');
  });

  it('WWW-Authenticate is NOT set on 429 (rate limited)', async () => {
    // burst=1 so the second bad auth exhausts the bucket
    const tightApp = createApp(
      makeConfig({ AUTH_FAIL_BURST: '1', AUTH_FAIL_PER_MIN: '1' }),
      stubPool,
      new ToolCatalog(),
    );
    try {
      await request(tightApp).post('/actions'); // 401
      const res = await request(tightApp).post('/actions'); // 429
      expect(res.status).toBe(429);
      expect(res.headers['www-authenticate']).toBeUndefined();
    } finally {
      tightApp.stop();
    }
  });

  it('429 AUTH_RATE_LIMITED produces an auth_rate_limited log line without token', async () => {
    const tightApp = createApp(
      makeConfig({ AUTH_FAIL_BURST: '1', AUTH_FAIL_PER_MIN: '1' }),
      stubPool,
      new ToolCatalog(),
    );
    clearLogs();
    try {
      await request(tightApp).post('/actions').set('Authorization', 'Bearer bad-token-not-real!!!'); // 401
      await request(tightApp).post('/actions').set('Authorization', 'Bearer bad-token-not-real!!!'); // 429
    } finally {
      tightApp.stop();
    }

    const rateLimitLines = logs()
      .filter(l => l['step'] === 'auth_rate_limited')
      .map(l => JSON.stringify(l));
    expect(rateLimitLines).toHaveLength(1);
    const parsed = JSON.parse(rateLimitLines[0]!);
    expect(parsed.level).toBe(40);
    expect(parsed.status).toBe(429);
    expect(parsed.ip).toBeDefined();
    expect(parsed.path).toBeDefined();
    // No token or Authorization value in the log line
    expect(rateLimitLines[0]!).not.toContain('bad-token-not-real');
    expect(rateLimitLines[0]!).not.toContain('Authorization');
    // Nor anywhere else in the output (request lines included).
    expect(rawLogs()).not.toContain('bad-token-not-real');
  });
});
