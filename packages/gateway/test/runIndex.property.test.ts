/**
 * Property: following the audit chain gives the run index exactly the genuine
 * runs that have not finished (by a verified event), whatever junk is mixed in,
 * however the events are split into batches, and with replays of events the
 * index already applied (a local event, then the same event from the follower).
 */
import fc from 'fast-check';
import { applyFollowed, IndexStore, type FollowedEvent } from '../src/runIndex/store';

const RUNS = 6;
const runId = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const LIFE = ['escalated', 'approved', 'executing', 'execution_claimed', 'outcome_unknown'] as const;
const END = ['executed', 'failed', 'blocked', 'rejected', 'expired'] as const;

/** One run's genuine events in lifecycle order (some prefix), maybe ending. */
const genuineRun = fc.record({
  genuine: fc.boolean(),
  steps: fc.integer({ min: 0, max: LIFE.length }),
  end: fc.option(fc.constantFrom(...END), { nil: undefined }),
});
const junk = fc.record({
  run: fc.integer({ min: 0, max: RUNS - 1 }),
  type: fc.constantFrom('proposed', ...LIFE, ...END, 'detail_viewed', 'quorum_vote'),
  at: fc.nat(),
});

fc.configureGlobal({ numRuns: 300 });

test('membership = genuine and not finished by a verified event; hints follow verified events', () => {
  fc.assert(fc.property(
    fc.array(genuineRun, { minLength: RUNS, maxLength: RUNS }), fc.array(junk, { maxLength: 30 }),
    fc.array(fc.integer({ min: 1, max: 10 }), { minLength: 1, maxLength: 8 }), fc.nat(),
    (runs, junkEvents, cuts, replayFrom) => {
      // The chain: each genuine run's events in order, junk anywhere (never before a
      // genuine run's own proposal: the database refuses events for a run id before
      // its row exists, and the row and its proposed event commit together).
      const chain: Array<Omit<FollowedEvent, 'seq'>> = [];
      runs.forEach((r, i) => {
        const id = runId(i);
        chain.push({ runId: id, type: 'proposed', valid: r.genuine });
        for (let k = 0; k < r.steps; k++) chain.push({ runId: id, type: LIFE[k]!, valid: r.genuine });
        if (r.end) chain.push({ runId: id, type: r.end, valid: r.genuine });
      });
      for (const j of junkEvents) {
        const id = runId(j.run);
        const first = chain.findIndex(e => e.runId === id);
        const at = first + 1 + (j.at % (chain.length - first));
        chain.splice(at, 0, { runId: id, type: j.type, valid: false });
      }
      const events: FollowedEvent[] = chain.map((e, i) => ({ ...e, seq: i + 1 }));
      const genuine = (id: string) => runs[Number(id.slice(-12))]!.genuine;

      const store = new IndexStore();
      // In batches of varying sizes, then a replay of a suffix (already applied).
      let at = 0;
      for (const c of cuts) {
        applyFollowed(store, events.slice(at, at + c), genuine);
        at += c;
      }
      applyFollowed(store, events.slice(at), genuine);
      const replay = events.slice(replayFrom % (events.length + 1));
      applyFollowed(store, replay, genuine);
      // A replay can re-add a run whose proposal it contains; following on to the end
      // (the follower always does) settles it again.
      runs.forEach((r, i) => {
        const id = runId(i);
        const expectIn = r.genuine && r.end === undefined;
        expect(store.has(id)).toBe(expectIn);
        if (expectIn) {
          const last = r.steps === 0 ? 'proposed' : LIFE[r.steps - 1]!;
          const want = last === 'escalated' ? 'pending_approval' : last === 'execution_claimed' ? 'executing' : last;
          expect(store.hint(id)!.state).toBe(want);
          expect(store.hint(id)!.claimed).toBe(r.steps >= 4);
        }
      });
    },
  ));
});
