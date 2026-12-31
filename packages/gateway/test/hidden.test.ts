/**
 * The hidden count of a list served from the run index (src/runIndex/hidden.ts):
 * a model of the chain, the rows and two index instances. Whatever the moment:
 *  - a genuine run is never counted as hidden;
 *  - `exact` (nothing unchecked) only when the count is right;
 *  - rows that can't be told apart are counted as unchecked, never dropped.
 */
import fc from 'fast-check';
import { classifyRows, coverage, HiddenCache, type HiddenAnswer } from '../src/runIndex/hidden';

interface Ev { seq: number; run: string; type: 'proposed' | 'finished' | 'other'; valid: boolean }
interface Row { id: string; genuine: boolean; working: boolean }

type Step =
  | { t: 'genuine'; by: 0 | 1 } | { t: 'junkRow'; events: number } | { t: 'junkEvent' }
  | { t: 'finish'; n: number } | { t: 'follow'; who: 0 | 1; by: number } | { t: 'check'; n: number };

const step: fc.Arbitrary<Step> = fc.oneof(
  fc.record({ t: fc.constant('genuine' as const), by: fc.constantFrom(0 as const, 1 as const) }),
  fc.record({ t: fc.constant('junkRow' as const), events: fc.nat(2) }),
  fc.record({ t: fc.constant('junkEvent' as const) }),
  fc.record({ t: fc.constant('finish' as const), n: fc.nat(20) }),
  fc.record({ t: fc.constant('follow' as const), who: fc.constantFrom(0 as const, 1 as const), by: fc.integer({ min: 1, max: 12 }) }),
  fc.record({ t: fc.constant('check' as const), n: fc.nat(20) }),
);

/** The chain and rows, and two instances that follow it (each applies its own runs at once). */
class Model {
  events: Ev[] = [];
  rows: Row[] = [];
  inst = [0, 1].map(() => ({ entries: new Set<string>(), w: 0, verdicts: new Map<string, boolean>() }));
  private n = 0;
  append(run: string, type: Ev['type'], valid: boolean): void { this.events.push({ seq: this.events.length + 1, run, type, valid }); }
  apply(s: Step): void {
    if (s.t === 'genuine') {
      const id = `g${++this.n}`;
      this.append(id, 'proposed', true);
      this.rows.push({ id, genuine: true, working: true });
      this.inst[s.by]!.entries.add(id);
    } else if (s.t === 'junkRow') {
      const id = `j${++this.n}`;
      this.rows.push({ id, genuine: false, working: true });
      for (let i = 0; i < s.events; i++) this.append(id, 'proposed', false);
    } else if (s.t === 'junkEvent') {
      const r = this.rows[this.n % Math.max(1, this.rows.length)];
      this.append(r?.id ?? 'x', r ? 'proposed' : 'other', false);
    } else if (s.t === 'finish') {
      const g = this.rows.filter(r => r.genuine && r.working);
      const r = g[s.n % Math.max(1, g.length)];
      if (r) { r.working = false; this.append(r.id, 'finished', true); }
    } else if (s.t === 'follow') {
      const x = this.inst[s.who]!;
      const to = Math.min(this.events.length, x.w + s.by);
      for (const e of this.events.slice(x.w, to)) {
        if (!e.valid) continue;
        if (e.type === 'proposed') x.entries.add(e.run);
        if (e.type === 'finished') x.entries.delete(e.run);
      }
      x.w = to;
    } else {
      const r = this.rows[s.n % Math.max(1, this.rows.length)];
      if (r) this.inst[s.n % 2]!.verdicts.set(r.id, r.genuine);
    }
  }
}

describe('hidden rows: the model', () => {
  it('no genuine run is ever hidden, nothing is dropped, and an exact count is the right one', () => {
    fc.assert(fc.property(
      fc.array(step, { maxLength: 60 }), fc.nat(30), fc.integer({ min: 1, max: 25 }), fc.boolean(),
      (steps, later, span, built) => {
        const m = new Model();
        const cut = Math.max(0, steps.length - later);
        for (const s of steps.slice(0, cut)) m.apply(s);
        // Captured now; the snapshot is taken after more has happened.
        const caps = m.inst.map(x => ({ entries: new Set(x.entries), w: x.w }));
        for (const s of steps.slice(cut)) m.apply(s);
        const working = m.rows.filter(r => r.working);
        caps.forEach((c, i) => {
          const { complete, rewound } = coverage(
            { watermark: { seq: c.w, hash: `h${c.w}` }, built }, { head: m.events.length, hashAtWatermark: `h${c.w}` }, span);
          expect(rewound).toBe(false);
          const recent = new Set(m.events.filter(e => e.type === 'proposed' && e.seq > c.w && e.seq <= c.w + span).map(e => e.run));
          const out = classifyRows({ rows: working.map(r => r.id), entries: c.entries, recent: complete ? recent : null }, id => m.inst[i]!.verdicts.get(id));
          const junk = working.filter(r => !r.genuine).length;
          expect(out.genuine + out.hidden + out.unchecked.length).toBe(working.length);
          expect(out.hidden).toBeLessThanOrEqual(junk);
          // Junk is hidden or unchecked: never taken for genuine.
          expect(out.hidden + out.unchecked.filter(id => id.startsWith('j')).length).toBe(junk);
          if (out.unchecked.length === 0) expect(out.hidden).toBe(junk);
        });
      }), { numRuns: 2000 });
  });

  it('incomplete recent scan, or an unusable watermark: a genuine run beyond the scanned window is unchecked, not hidden', () => {
    const rows = ['entry', 'beyond', 'junk-failed', 'junk-unknown'];
    const entries = new Set(['entry']);
    const verdict = (id: string) => (id === 'junk-failed' ? false : undefined);
    const at = (head: number, hash: string | null) => ({ head, hashAtWatermark: hash });
    const w = { seq: 100, hash: 'h' };
    const cases = [
      coverage({ watermark: w, built: true }, at(111, 'h'), 10),        // events beyond the scanned window
      coverage({ watermark: w, built: true }, at(105, 'other'), 10),    // the event at W was replaced (a restore)
      coverage({ watermark: w, built: true }, at(105, null), 10),       // ... or is gone
      coverage({ watermark: w, built: true }, at(99, 'h'), 10),         // the head is behind W
      coverage({ watermark: w, built: false }, at(105, 'h'), 10),       // still building
      coverage({ watermark: null, built: false }, at(105, null), 10),
    ];
    for (const c of cases) {
      expect(c.complete).toBe(false);
      const out = classifyRows({ rows, entries, recent: null }, verdict);
      expect(out).toEqual({ genuine: 1, hidden: 1, unchecked: ['beyond', 'junk-unknown'] });
    }
    expect(cases.map(c => c.rewound)).toEqual([false, true, true, true, false, false]);
    // The same rows with a complete scan that names the new run: it alone is unchecked.
    expect(coverage({ watermark: w, built: true }, at(110, 'h'), 10)).toEqual({ complete: true, rewound: false });
    expect(classifyRows({ rows, entries, recent: new Set(['beyond']) }, verdict))
      .toEqual({ genuine: 1, hidden: 2, unchecked: ['beyond'] });
  });
});

describe('HiddenCache', () => {
  const answer = (hidden: number): HiddenAnswer => ({ hidden, unchecked: 0, exact: true, rewound: false });

  it('one computation in flight per state, shared; the finished answer is kept; states are separate', async () => {
    const cache = new HiddenCache(60_000);
    let n = 0;
    const compute = async () => { const mine = ++n; await new Promise(r => setImmediate(r)); return answer(mine); };
    const got = await Promise.all([cache.get('pending_approval', compute), cache.get('pending_approval', compute), cache.get('outcome_unknown', compute)]);
    expect(got.map(g => g.hidden)).toEqual([1, 1, 2]);
    expect(n).toBe(2);
    expect(got[0]).toBe(got[1]);
    expect(await cache.get('pending_approval', compute)).toBe(got[0]);
    expect(n).toBe(2);
  });

  it('a failed computation is not kept, and an expired answer is computed again', async () => {
    const cache = new HiddenCache(0);
    await expect(cache.get('pending_approval', () => Promise.reject(new Error('x')))).rejects.toThrow('x');
    expect((await cache.get('pending_approval', async () => answer(5))).hidden).toBe(5);
    expect((await cache.get('pending_approval', async () => answer(6))).hidden).toBe(6);
  });
});
