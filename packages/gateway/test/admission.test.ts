/**
 * Unit tests for pre-auth admission middleware and post-auth actor throttle.
 * No DB required.
 */
import type { Request, Response, NextFunction } from 'express';
import { preAuthAdmission } from '../src/middleware/admission';
import { createActorThrottle } from '../src/middleware/actorThrottle';
import { ReasonCode } from '../src/errors/codes';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeReq(overrides: Partial<{
  method: string; headers: Record<string, string>;
}>): Request {
  return { method: 'POST', headers: {}, ...overrides } as unknown as Request;
}

function makeRes() {
  const res = {
    _status: 0,
    _body: undefined as unknown,
    _headers: {} as Record<string, string>,
    _closeHandlers: [] as (() => void)[],
    status(code: number) { this._status = code; return this; },
    json(body: unknown) { this._body = body; return this; },
    set(k: string, v: string) { this._headers[k] = v; return this; },
    on(event: string, fn: () => void) { if (event === 'close') this._closeHandlers.push(fn); },
    _close() { this._closeHandlers.forEach(fn => fn()); },
  };
  return res;
}

// ---------------------------------------------------------------------------
// preAuthAdmission
// ---------------------------------------------------------------------------

describe('preAuthAdmission', () => {
  const mw = preAuthAdmission();
  const next = jest.fn();
  beforeEach(() => next.mockClear());

  it('allows GET requests unconditionally', () => {
    const req = makeReq({ method: 'GET', headers: {} });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res._status).toBe(0); // untouched
  });

  it('Content-Length > 300 KB returns 413 without calling next', () => {
    const req = makeReq({ headers: { 'content-length': '400000', 'content-type': 'application/json' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(res._status).toBe(413);
    expect(res._body).toMatchObject({ error: 'PAYLOAD_TOO_LARGE' });
    expect(next).not.toHaveBeenCalled();
  });

  it('Content-Length exactly 300 KB passes', () => {
    const req = makeReq({ headers: { 'content-length': String(300 * 1024), 'content-type': 'application/json' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('Content-Type: text/plain with a body returns 415', () => {
    const req = makeReq({ headers: { 'content-type': 'text/plain', 'content-length': '5' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(res._status).toBe(415);
    expect(next).not.toHaveBeenCalled();
  });

  it('Content-Type: application/json passes', () => {
    const req = makeReq({ headers: { 'content-type': 'application/json' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('Content-Type: application/json; charset=utf-8 passes', () => {
    const req = makeReq({ headers: { 'content-type': 'application/json; charset=utf-8' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('missing Content-Type WITH a body returns 415', () => {
    const req = makeReq({ headers: { 'content-length': '10' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(res._status).toBe(415);
    expect(next).not.toHaveBeenCalled();
  });

  it('bodyless POST (no Content-Length, no Transfer-Encoding) passes through', () => {
    const req = makeReq({ headers: {} }); // no body signals
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res._status).toBe(0);
  });

  it('POST with Transfer-Encoding and no Content-Type returns 415', () => {
    const req = makeReq({ headers: { 'transfer-encoding': 'chunked' } });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(res._status).toBe(415);
    expect(next).not.toHaveBeenCalled();
  });

  it('POST /approval/:id/reject — no body, no Content-Type passes through', () => {
    // Simulates reject endpoint: POST with no body signals
    const req = makeReq({ method: 'POST', headers: {} });
    const res = makeRes();
    mw(req, res as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);
    expect(res._status).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// createActorThrottle
// ---------------------------------------------------------------------------

function makeThrottleReq(actorId: string): Request {
  return { identity: { actorId, role: 'agent' } } as unknown as Request;
}

describe('createActorThrottle', () => {
  it('allows requests below the in-flight limit', () => {
    const throttle = createActorThrottle({ maxInFlightPerActor: 2, bucketCapacity: 100, bucketRefillPerSec: 100 });
    const next = jest.fn();
    const res1 = makeRes(), res2 = makeRes();
    throttle.handler(makeThrottleReq('a1'), res1 as unknown as Response, next as NextFunction);
    throttle.handler(makeThrottleReq('a1'), res2 as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(2);
  });

  it('blocks the third request from the same actor and returns 429', () => {
    const throttle = createActorThrottle({ maxInFlightPerActor: 2, bucketCapacity: 100, bucketRefillPerSec: 100 });
    const next = jest.fn();
    throttle.handler(makeThrottleReq('a2'), makeRes() as unknown as Response, next as NextFunction);
    throttle.handler(makeThrottleReq('a2'), makeRes() as unknown as Response, next as NextFunction);
    const res3 = makeRes();
    throttle.handler(makeThrottleReq('a2'), res3 as unknown as Response, next as NextFunction);
    expect(res3._status).toBe(429);
    expect(res3._body).toMatchObject({ error: ReasonCode.RATE_LIMITED });
    expect(res3._headers['Retry-After']).toBe('1');
    expect(next).toHaveBeenCalledTimes(2); // first two passed
  });

  it('approver is unaffected when agent is at its limit', () => {
    const throttle = createActorThrottle({ maxInFlightPerActor: 1, bucketCapacity: 100, bucketRefillPerSec: 100 });
    const next = jest.fn();
    // agent fills its slot
    throttle.handler(makeThrottleReq('agent-001'), makeRes() as unknown as Response, next as NextFunction);
    // second agent request is blocked
    const agentRes = makeRes();
    throttle.handler(makeThrottleReq('agent-001'), agentRes as unknown as Response, next as NextFunction);
    expect(agentRes._status).toBe(429);
    // approver has its own independent counter — still passes
    const approverRes = makeRes();
    throttle.handler(
      { identity: { actorId: 'approver-001', role: 'approver' } } as unknown as Request,
      approverRes as unknown as Response,
      next as NextFunction,
    );
    expect(approverRes._status).toBe(0); // passed
    expect(next).toHaveBeenCalledTimes(2); // agent-001 (first) + approver-001
  });

  it('in-flight counter decrements on response close — no leak', () => {
    const throttle = createActorThrottle({ maxInFlightPerActor: 1, bucketCapacity: 100, bucketRefillPerSec: 100 });
    const next = jest.fn();

    const res1 = makeRes();
    throttle.handler(makeThrottleReq('a3'), res1 as unknown as Response, next as NextFunction);
    expect(next).toHaveBeenCalledTimes(1);

    // second request blocked while first is in-flight
    const res2 = makeRes();
    throttle.handler(makeThrottleReq('a3'), res2 as unknown as Response, next as NextFunction);
    expect(res2._status).toBe(429);

    // first response closes → counter decrements
    res1._close();

    // now a new request passes
    const res3 = makeRes();
    throttle.handler(makeThrottleReq('a3'), res3 as unknown as Response, next as NextFunction);
    expect(res3._status).toBe(0); // passed
    expect(next).toHaveBeenCalledTimes(2);
  });

  it('token bucket rejects when tokens are exhausted and returns Retry-After', () => {
    // bucket capacity 2, no refill
    const throttle = createActorThrottle({ maxInFlightPerActor: 100, bucketCapacity: 2, bucketRefillPerSec: 0 });
    const next = jest.fn();
    // consume both tokens (use different res objects so in-flight doesn't block)
    const r1 = makeRes(); throttle.handler(makeThrottleReq('a4'), r1 as unknown as Response, next as NextFunction); r1._close();
    const r2 = makeRes(); throttle.handler(makeThrottleReq('a4'), r2 as unknown as Response, next as NextFunction); r2._close();
    // now bucket empty
    const r3 = makeRes();
    throttle.handler(makeThrottleReq('a4'), r3 as unknown as Response, next as NextFunction);
    expect(r3._status).toBe(429);
    expect(r3._headers['Retry-After']).toBeTruthy();
    expect(next).toHaveBeenCalledTimes(2);
  });
});

// ---------------------------------------------------------------------------
// loadConfig boot-time validation
// ---------------------------------------------------------------------------

describe('loadConfig — admission-control boot validation', () => {
  const BASE = {
    AGENT_ID: 'agent-001', AGENT_TOKEN: 'agent-token-that-is-32-chars-min',
    APPROVER_ID: 'approver-001', APPROVER_TOKEN: 'approver-token-that-is-32chars!!',
    AUDIT_HMAC_KEYS: 'k1:test-audit-key-that-is-32-chars!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'a'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
    DATABASE_URL: 'postgres://localhost/test',
    REDACTION_HMAC_KEY: 'adm-redaction-key-that-is-32chars!!',
  };

  function withEnv(overrides: Record<string, string | undefined>, fn: () => void) {
    const saved: Record<string, string | undefined> = {};
    for (const k of Object.keys({ ...BASE, ...overrides })) saved[k] = process.env[k];
    Object.assign(process.env, BASE, overrides);
    try { fn(); } finally { Object.assign(process.env, saved); }
  }

  it('throws when MAX_INFLIGHT_PER_ACTOR >= DB_POOL_MAX / 2', () => {
    withEnv({ DB_POOL_MAX: '10', MAX_INFLIGHT_PER_ACTOR: '5' }, () => {
      // 5 >= 10/2 = 5, so should throw
      const { loadConfig } = require('../src/config');
      expect(() => loadConfig()).toThrow(/MAX_INFLIGHT_PER_ACTOR/);
    });
  });

  it('passes when MAX_INFLIGHT_PER_ACTOR < DB_POOL_MAX / 2', () => {
    withEnv({ DB_POOL_MAX: '20', MAX_INFLIGHT_PER_ACTOR: '5' }, () => {
      // 5 < 20/2 = 10 → valid
      const { loadConfig } = require('../src/config');
      expect(() => loadConfig()).not.toThrow();
    });
  });

  it('throws when DB_POOL_MAX is not a positive integer', () => {
    withEnv({ DB_POOL_MAX: '0' }, () => {
      const { loadConfig } = require('../src/config');
      expect(() => loadConfig()).toThrow(/DB_POOL_MAX/);
    });
  });
});
