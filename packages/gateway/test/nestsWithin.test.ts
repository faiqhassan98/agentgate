/** nestsWithin: the depth check on stored jsonb before it is serialized (GET /audit). */
import fc from 'fast-check';
import { nestsWithin } from '../src/audit/jsonbSafe';

const depthOf = (v: unknown): number => (v === null || typeof v !== 'object' ? 0 : 1 + Math.max(0, ...Object.values(v).map(depthOf)));

it('agrees with the depth of any JSON value', () => {
  fc.assert(fc.property(fc.jsonValue({ maxDepth: 6 }), fc.integer({ min: 0, max: 8 }), (v, max) => {
    const parsed = JSON.parse(JSON.stringify(v)) as unknown;
    expect(nestsWithin(parsed, max)).toBe(depthOf(parsed) <= max);
  }));
});

it('answers for jsonb far deeper than JSON.stringify can take', () => {
  let v: unknown = 1;
  for (let i = 0; i < 16_000; i++) v = i % 2 ? [v] : { a: v };
  expect(nestsWithin(v, 64)).toBe(false);
});

it('an array of a million elements costs no memory per element', () => {
  const v = { a: Array.from({ length: 1_000_000 }, () => 0) };
  const before = process.memoryUsage().heapUsed;
  expect(nestsWithin(v, 64)).toBe(true);
  // The old check kept an [element, depth] pair per element: over 50 MB here.
  expect(process.memoryUsage().heapUsed - before).toBeLessThan(16 * 1024 * 1024);
});
