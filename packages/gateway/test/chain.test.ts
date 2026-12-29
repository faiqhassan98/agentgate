import type { PoolClient } from 'pg';
import { canonicalize, hashCanonical } from '../src/audit/canonical';
import { chainEvent, verifyChain, GENESIS_HASH, ChainedEvent, CURRENT_HASH_VERSION } from '../src/audit/chain';
import { makeKeyRing } from '../src/config';
import { loadChain } from '../src/audit/writer';

const KEY = 'test-key';
const KEY_RING = makeKeyRing(KEY);

describe('canonicalize', () => {
  it('is key-order independent', () => {
    const h = (v: unknown) => hashCanonical(canonicalize(v));
    expect(h({ a: 1, b: { y: 2, x: [1, 'z'] } })).toBe(h({ b: { x: [1, 'z'], y: 2 }, a: 1 }));
  });
  it('rejects excessive nesting', () => {
    let deep: unknown = 1;
    for (let i = 0; i < 25; i++) deep = { d: deep };
    expect(() => canonicalize(deep)).toThrow(/max depth/);
  });
  it('rejects NaN/Infinity', () => {
    expect(() => canonicalize({ n: NaN })).toThrow();
  });
});

function build(n: number): ChainedEvent[] {
  const out: ChainedEvent[] = [];
  let head = { seqNo: 0, eventHash: GENESIS_HASH };
  for (let i = 0; i < n; i++) {
    const e = chainEvent({ actionRunId: `r${i}`, correlationId: 'test-correlation', eventType: 'executed', actorId: 'a', toolName: 't', payloadHash: 'p' },
      head, KEY_RING, new Date(Date.UTC(2026, 0, 1, 0, 0, i)));
    out.push(e);
    head = { seqNo: e.seqNo, eventHash: e.eventHash };
  }
  return out;
}

describe('hash chain', () => {
  it('verifies an intact chain', () => {
    expect(verifyChain(build(5), KEY_RING)).toMatchObject({ valid: true, count: 5 });
  });
  it('detects an altered row', () => {
    const c = build(5); c[2] = { ...c[2]!, actorId: 'attacker' };
    expect(verifyChain(c, KEY_RING)).toMatchObject({ valid: false, brokenAtSeq: 3 });
  });
  it('detects a deleted row', () => {
    const c = build(5); c.splice(1, 1);
    expect(verifyChain(c, KEY_RING)).toMatchObject({ valid: false, brokenAtSeq: 3, why: expect.stringMatching(/gap/) });
  });
  it('detects a full rewrite without the HMAC key', () => {
    expect(verifyChain(build(3), makeKeyRing('wrong-key'))).toMatchObject({ valid: false, brokenAtSeq: 1 });
  });
  it('fails on an unknown hmac_key_id', () => {
    const events = build(3);
    events[0] = { ...events[0]!, hmacKeyId: 'nonexistent-key' };
    expect(verifyChain(events, KEY_RING)).toMatchObject({ valid: false, brokenAtSeq: 1, why: expect.stringMatching(/unknown hmac_key_id/) });
  });
});

describe('hash_version', () => {
  it('chainEvent stamps CURRENT_HASH_VERSION on every event', () => {
    const events = build(3);
    for (const e of events) expect(e.hashVersion).toBe(CURRENT_HASH_VERSION);
  });

  it('verifyChain fails closed on an unknown hash_version', () => {
    const events = build(3);
    events[1] = { ...events[1]!, hashVersion: 99 };
    expect(verifyChain(events, KEY_RING)).toMatchObject({
      valid: false, brokenAtSeq: 2, why: expect.stringMatching(/unknown hash_version 99/),
    });
  });

  it('altering hash_version on a stored row breaks event_hash verification', () => {
    // Build a valid chain, then flip hashVersion on event 2 without recomputing eventHash.
    // hashedContent includes v:hashVersion, so the HMAC no longer matches.
    const events = build(3);
    events[1] = { ...events[1]!, hashVersion: 2 };
    expect(verifyChain(events, KEY_RING)).toMatchObject({
      valid: false, brokenAtSeq: 2,
    });
  });
});

describe('correlation_id binding (migration 026)', () => {
  const head = { seqNo: 0, eventHash: GENESIS_HASH };
  const now = new Date('2026-01-01T00:00:00Z');
  const base = { actionRunId: 'r1', eventType: 'approved' as const, actorId: 'a', toolName: 't', payloadHash: 'p' };

  it('a run event carries its correlation_id in the HMAC\'d metadata', () => {
    const e = chainEvent({ ...base, correlationId: 'c-1', metadata: { from: 'pending_approval', to: 'approved' } }, head, KEY_RING, now);
    expect(e.metadata).toEqual({ from: 'pending_approval', to: 'approved', correlation_id: 'c-1' });
    expect(verifyChain([e], KEY_RING)).toMatchObject({ valid: true });
    // Moving the event to another run's correlation_id breaks its HMAC.
    expect(verifyChain([{ ...e, metadata: { ...(e.metadata as object), correlation_id: 'c-2' } }], KEY_RING)).toMatchObject({ valid: false });
  });

  it('metadata cannot override the correlation_id', () => {
    const e = chainEvent({ ...base, correlationId: 'c-1', metadata: { correlation_id: 'c-evil' } }, head, KEY_RING, now);
    expect((e.metadata as Record<string, unknown>)['correlation_id']).toBe('c-1');
  });

  it.each([undefined, ''])('throws for a run event with correlationId %p', correlationId => {
    expect(() => chainEvent({ ...base, correlationId } as never, head, KEY_RING, now)).toThrow(/without its correlation_id/);
  });

  it.each([[['a']], ['text'], [42]])('throws for run-event metadata that is not an object: %p', metadata => {
    expect(() => chainEvent({ ...base, correlationId: 'c-1', metadata } as never, head, KEY_RING, now)).toThrow(/metadata must be an object/);
  });

  it('run-less events are unchanged (no correlation_id added)', () => {
    const e = chainEvent({ actionRunId: null, eventType: 'identity_created', actorId: 'a', toolName: 't', payloadHash: 'p', metadata: ['x'] }, head, KEY_RING, now);
    expect(e.metadata).toEqual(['x']);
  });
});

describe('loadChain: does not apply ?? fallbacks', () => {
  it('returns the actual hmac_key_id from the row (not a hardcoded fallback)', async () => {
    const fakeRow = {
      seq_no: '1', action_run_id: 'run-1', event_type: 'executed',
      actor_id: 'actor', tool_name: 'tool', payload_hash: 'h'.repeat(64),
      payload_redacted: null, metadata: null,
      prev_event_hash: 'prev', event_hash: 'hash',
      hmac_key_id: 'custom-key-id',
      created_at: new Date('2026-01-01').toISOString(),
      hash_version: 3,
    };
    const client = {
      query: () => Promise.resolve({ rows: [fakeRow] }),
    } as unknown as PoolClient;

    const events = await loadChain(client);
    expect(events[0]!.hmacKeyId).toBe('custom-key-id');
    expect(events[0]!.hashVersion).toBe(3);
  });

  it('propagates undefined hmac_key_id without substituting a fallback', async () => {
    // Simulates a DB driver returning null/undefined for a column.
    // With `?? 'k1'` fallback the result would be 'k1'; without it, undefined.
    const fakeRow = {
      seq_no: '1', action_run_id: 'run-1', event_type: 'executed',
      actor_id: 'actor', tool_name: 'tool', payload_hash: 'h'.repeat(64),
      payload_redacted: null, metadata: null,
      prev_event_hash: 'prev', event_hash: 'hash',
      hmac_key_id: undefined,         // NULL from DB driver
      created_at: new Date('2026-01-01').toISOString(),
      hash_version: undefined,        // NULL from DB driver
    };
    const client = {
      query: () => Promise.resolve({ rows: [fakeRow] }),
    } as unknown as PoolClient;

    const events = await loadChain(client);
    // Without fallback: undefined passes through → not 'k1' or 1
    expect(events[0]!.hmacKeyId).toBeUndefined();
    expect(events[0]!.hashVersion).toBeUndefined();
  });
});
