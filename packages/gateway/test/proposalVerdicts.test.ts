/**
 * ProposalVerdicts (src/audit/proposals.ts): bounded in two generations, so a
 * long walk never drops every verdict at once (fad9bdf cleared the whole map
 * when it reached 500,000 entries).
 */
import fc from 'fast-check';
import { ProposalVerdicts } from '../src/audit/proposals';

const ref = (i: number) => ({ id: `run-${i}`, correlation_id: `c-${i}` });

describe('ProposalVerdicts', () => {
  it('keeps the newer half when full: the most recent verdicts survive', () => {
    const v = new ProposalVerdicts(10);
    for (let i = 0; i < 10; i++) v.set(ref(i), i % 2 === 0);
    expect(v.size).toBe(10);
    v.set(ref(10), true); // the newer generation (5..9) becomes the older; 0..4 are dropped
    expect(v.size).toBe(6);
    for (let i = 5; i <= 10; i++) expect(v.get(ref(i))).toBe(i === 10 ? true : i % 2 === 0);
    for (let i = 0; i < 5; i++) expect(v.get(ref(i))).toBeUndefined();
  });

  it('a verdict read from the older generation moves to the newer one', () => {
    const v = new ProposalVerdicts(4);
    v.set(ref(1), true); v.set(ref(2), false);
    v.set(ref(3), true); // 1, 2 become the older generation
    expect(v.get(ref(1))).toBe(true); // moved to the newer one
    v.set(ref(4), true); v.set(ref(5), true); // drops the older generation (2)
    expect(v.get(ref(1))).toBe(true);
    expect(v.get(ref(2))).toBeUndefined();
  });

  it('property: never more than max entries, and the last max/2 verdicts set are always kept', () => {
    fc.assert(fc.property(fc.integer({ min: 2, max: 50 }), fc.array(fc.tuple(fc.integer({ min: 0, max: 200 }), fc.boolean()), { maxLength: 400 }),
      (max, ops) => {
        const v = new ProposalVerdicts(max);
        const last = new Map<number, boolean>();
        const order: number[] = [];
        for (const [i, ok] of ops) {
          v.set(ref(i), ok);
          last.set(i, ok);
          order.push(i);
          expect(v.size).toBeLessThanOrEqual(max);
        }
        const recent = [...new Set(order.slice().reverse())].slice(0, Math.floor(max / 2));
        for (const i of recent) expect(v.get(ref(i))).toBe(last.get(i));
      }));
  });

  it('unbounded with Infinity (recover-runs)', () => {
    const v = new ProposalVerdicts(Infinity);
    for (let i = 0; i < 10_000; i++) v.set(ref(i), true);
    expect(v.size).toBe(10_000);
    expect(v.get(ref(0))).toBe(true);
  });
});
