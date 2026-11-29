import { canonicalize, payloadHash } from '../src/audit/canonical';
import { chainEvent, verifyChain, GENESIS_HASH, ChainedEvent } from '../src/audit/chain';

const KEY = 'test-key';

describe('canonicalize', () => {
  it('is key-order independent', () => {
    expect(payloadHash({ a: 1, b: { y: 2, x: [1, 'z'] } })).toBe(payloadHash({ b: { x: [1, 'z'], y: 2 }, a: 1 }));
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
    const e = chainEvent({ actionRunId: `r${i}`, eventType: 'executed', actorId: 'a', toolName: 't', payloadHash: 'p' },
      head, KEY, new Date(Date.UTC(2026, 0, 1, 0, 0, i)));
    out.push(e);
    head = { seqNo: e.seqNo, eventHash: e.eventHash };
  }
  return out;
}

describe('hash chain', () => {
  it('verifies an intact chain', () => {
    expect(verifyChain(build(5), KEY)).toMatchObject({ valid: true, count: 5 });
  });
  it('detects an altered row', () => {
    const c = build(5); c[2] = { ...c[2], actorId: 'attacker' };
    expect(verifyChain(c, KEY)).toMatchObject({ valid: false, brokenAtSeq: 3 });
  });
  it('detects a deleted row', () => {
    const c = build(5); c.splice(1, 1);
    expect(verifyChain(c, KEY)).toMatchObject({ valid: false, brokenAtSeq: 3, why: expect.stringMatching(/gap/) });
  });
  it('detects a full rewrite without the HMAC key', () => {
    expect(verifyChain(build(3), 'wrong-key')).toMatchObject({ valid: false, brokenAtSeq: 1 });
  });
});
