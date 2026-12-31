/**
 * The run index's pure parts (src/runIndex): what each audit event type does to
 * it, the store and its hints, and the queue's in-memory order.
 */
import { AUDIT_EVENT_TYPES } from '../src/audit/chain';
import { INDEX_EVENT_ACTIONS, indexActionFor, STATE_CHANGING_TYPES } from '../src/runIndex/classify';
import { applyFollowed, IndexStore, keyCompare, type QueueKey } from '../src/runIndex/store';

describe('every audit event type is classified for the index', () => {
  it('each entry of AUDIT_EVENT_TYPES has exactly one action, and nothing else is classified', () => {
    expect(Object.keys(INDEX_EVENT_ACTIONS).sort()).toEqual([...AUDIT_EVENT_TYPES].sort());
    for (const t of AUDIT_EVENT_TYPES) expect(['adds', 'updates', 'removes', 'ignores']).toContain(INDEX_EVENT_ACTIONS[t].kind);
  });

  it('adds on proposed; updates on every other state change; removes on finishing events only', () => {
    const by = (k: string) => AUDIT_EVENT_TYPES.filter(t => INDEX_EVENT_ACTIONS[t].kind === k).sort();
    expect(by('adds')).toEqual(['proposed']);
    expect(by('updates')).toEqual(['approved', 'escalated', 'executing', 'execution_claimed', 'outcome_unknown']);
    // outcome_unknown is not finishing: late results still arrive (executed or failed).
    expect(by('removes')).toEqual(['blocked', 'executed', 'expired', 'failed', 'rejected']);
    expect(STATE_CHANGING_TYPES.sort()).toEqual([...by('adds'), ...by('updates'), ...by('removes')].sort());
  });

  it('an unknown type is ignored', () => {
    expect(indexActionFor('something_new').kind).toBe('ignores');
  });
});

describe('IndexStore', () => {
  const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

  it('adds, updates and removes; a removed slot is reused', () => {
    const s = new IndexStore();
    expect(s.add(id(1), s.nextStamp())).toBe(true);
    expect(s.add(id(1), s.nextStamp())).toBe(false);
    s.applyEvent(id(1), indexActionFor('escalated'), s.nextStamp());
    expect(s.hint(id(1))!.state).toBe('pending_approval');
    s.applyEvent(id(1), indexActionFor('approved'), s.nextStamp());
    s.applyEvent(id(1), indexActionFor('executing'), s.nextStamp());
    s.applyEvent(id(1), indexActionFor('execution_claimed'), s.nextStamp());
    expect(s.hint(id(1))).toMatchObject({ state: 'executing', claimed: true });
    s.applyEvent(id(1), indexActionFor('outcome_unknown'), s.nextStamp());
    expect(s.hint(id(1))!.state).toBe('outcome_unknown');
    s.applyEvent(id(1), indexActionFor('executed'), s.nextStamp());
    expect(s.has(id(1))).toBe(false);
    s.add(id(2), s.nextStamp());
    expect(s.size).toBe(1);
  });

  it('a row read never overwrites a hint changed after the read began (both orders)', () => {
    const s = new IndexStore();
    s.add(id(1), s.nextStamp());
    // The read begins, then an event changes the hint, then the (older) read result arrives: ignored.
    const readStart = s.nextStamp();
    s.applyEvent(id(1), indexActionFor('approved'), s.nextStamp());
    expect(s.applyRow(id(1), { state: 'pending_approval', claimed: false, createdUs: 1, updatedUs: 2, ttlUs: 3 }, readStart)).toBe(false);
    expect(s.hint(id(1))!.state).toBe('approved');
    // The event first, then a read that began after it: the row wins (it is newer).
    const later = s.nextStamp();
    expect(s.applyRow(id(1), { state: 'executing', claimed: true, createdUs: 1, updatedUs: 5, ttlUs: 3 }, later)).toBe(true);
    expect(s.hint(id(1))).toMatchObject({ state: 'executing', claimed: true, updatedUs: 5, rowKnown: true });
    // Two reads: the one that began first can't overwrite the one that began later.
    const r1 = s.nextStamp();
    const r2 = s.nextStamp();
    expect(s.applyRow(id(1), { state: 'failed', claimed: true, createdUs: 1, updatedUs: 9, ttlUs: 3 }, r2)).toBe(true);
    expect(s.applyRow(id(1), { state: 'executing', claimed: true, createdUs: 1, updatedUs: 6, ttlUs: 3 }, r1)).toBe(false);
    expect(s.hint(id(1))!.state).toBe('other');
  });

  it('a row read removes nothing (only a missing row or a verified finishing event does)', () => {
    const s = new IndexStore();
    s.add(id(1), s.nextStamp());
    s.applyRow(id(1), { state: 'executed', claimed: false, createdUs: 1, updatedUs: 1, ttlUs: null }, s.nextStamp());
    expect(s.has(id(1))).toBe(true);
    expect(s.removeIfMissing(id(1), s.nextStamp())).toBe(true);
    expect(s.has(id(1))).toBe(false);
  });

  it('over its limit it warns (once per period) and drops nothing', () => {
    const warned: number[] = [];
    const s = new IndexStore({ warnEntries: 10, onOverLimit: n => warned.push(n), warnEveryMs: 60_000 });
    for (let i = 0; i < 50; i++) s.add(id(i), s.nextStamp());
    expect(s.size).toBe(50);
    expect(warned).toEqual([11]);
  });

  it('keeps microsecond times exactly', () => {
    const s = new IndexStore();
    s.add(id(1), s.nextStamp());
    const us = 1_798_765_432_123_457; // 2027, at microsecond resolution
    s.applyRow(id(1), { state: 'pending_approval', claimed: false, createdUs: us, updatedUs: us + 1, ttlUs: null }, s.nextStamp());
    expect(s.hint(id(1))).toMatchObject({ createdUs: us, updatedUs: us + 1 });
  });
});

describe('the queue order in memory is SQL order: time, then id', () => {
  const s = new IndexStore();
  const base = 1_798_765_432_000_000;
  // Runs that differ only in microseconds, and runs at the same microsecond (then by id).
  const ids = ['0f', 'a1', '3c', 'ff', '00', '7d', 'b2', '55'].map((h, i) => `${h}000000-0000-4000-8000-00000000000${i}`);
  const times = [base + 3, base + 1, base + 1, base + 2, base + 1, base, base + 2, base + 3];
  ids.forEach((id, i) => {
    s.add(id, s.nextStamp());
    s.applyRow(id, { state: 'pending_approval', claimed: false, createdUs: times[i]!, updatedUs: times[(i + 3) % 8]!, ttlUs: null }, s.nextStamp());
  });
  const sqlOrder = (col: 'createdUs' | 'updatedUs', dir: 1 | -1) =>
    ids.map(id => ({ id, t: s.hint(id)![col]! }))
      .sort((a, b) => dir * (a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)))
      .map(x => x.id);

  for (const sort of ['created_at_asc', 'updated_at_desc'] as const) {
    it(`${sort}: pages of every size cover every run once, in order`, () => {
      const want = sqlOrder(sort === 'created_at_asc' ? 'createdUs' : 'updatedUs', sort === 'created_at_asc' ? 1 : -1);
      for (const k of [1, 2, 3, 5, 8]) {
        const seen: string[] = [];
        let cursor: QueueKey | null = null;
        for (;;) {
          const page = s.topK('pending_approval', sort, cursor, k);
          if (page.length === 0) break;
          seen.push(...page.map(p => p.id));
          cursor = page[page.length - 1]!;
        }
        expect(seen).toEqual(want);
      }
    });
  }

  it('keyCompare orders by time then id, both directions', () => {
    expect(keyCompare({ t: 1, id: 'b' }, { t: 2, id: 'a' }, 'created_at_asc')).toBeLessThan(0);
    expect(keyCompare({ t: 1, id: 'a' }, { t: 1, id: 'b' }, 'created_at_asc')).toBeLessThan(0);
    expect(keyCompare({ t: 2, id: 'a' }, { t: 1, id: 'b' }, 'updated_at_desc')).toBeLessThan(0);
    expect(keyCompare({ t: 1, id: 'b' }, { t: 1, id: 'a' }, 'updated_at_desc')).toBeLessThan(0);
  });
});

describe('applyFollowed', () => {
  it('adds only genuine runs, from a valid proposed event', () => {
    const s = new IndexStore();
    const r = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
    applyFollowed(s, [
      { seq: 1, runId: r(1), type: 'proposed', valid: true },
      { seq: 2, runId: r(2), type: 'proposed', valid: false },
      { seq: 3, runId: r(3), type: 'proposed', valid: true },
      { seq: 4, runId: r(1), type: 'escalated', valid: true },
      { seq: 5, runId: r(1), type: 'approved', valid: false }, // junk: ignored
      { seq: 6, runId: r(3), type: 'blocked', valid: true },
    ], id => id !== r(2));
    expect(s.has(r(1))).toBe(true);
    expect(s.hint(r(1))!.state).toBe('pending_approval');
    expect(s.has(r(2))).toBe(false);
    expect(s.has(r(3))).toBe(false);
  });
});
