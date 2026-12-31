/**
 * Bounded event reads (src/audit/eventReads.ts, migration 032): grouping by
 * bytes, oversized rows marked unreadable, and no read in src that loads an
 * event's variable columns without the size guard.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { groupByBudget, readCost } from '../src/audit/eventReads';
import { chainedEventFromRow } from '../src/audit/chain';
import {
  AUDIT_EVENT_MAX_BYTES, EVENT_READ_BUDGET_BYTES, EVENT_READ_MAX_ROWS, EVENT_ROW_OVERHEAD_BYTES,
} from '../src/db/sizeLimits';

const MB = 1024 * 1024;

describe('groupByBudget', () => {
  it('keeps each group within the budget, in order, at least one row each', () => {
    const locs = [1, 2, 3, 4, 5].map(seq => ({ seq, size: 12 * MB }));
    const groups = groupByBudget(locs);
    expect(groups.flat().map(l => l.seq)).toEqual([1, 2, 3, 4, 5]);
    for (const g of groups) {
      expect(g.length).toBeGreaterThanOrEqual(1);
      expect(g.reduce((n, l) => n + readCost(l.size), 0)).toBeLessThanOrEqual(EVENT_READ_BUDGET_BYTES);
    }
    // The budget is one event at the limit (it is shared by the whole process), so two of these never fit together.
    expect(groups.map(g => g.length)).toEqual([1, 1, 1, 1, 1]);
    expect(groupByBudget([1, 2, 3, 4, 5].map(seq => ({ seq, size: 7 * MB }))).map(g => g.length)).toEqual([2, 2, 1]);
  });

  it('an oversized event costs only its fixed columns (they are all that is read)', () => {
    expect(readCost(AUDIT_EVENT_MAX_BYTES + 1)).toBe(EVENT_ROW_OVERHEAD_BYTES);
    expect(readCost(1000)).toBe(EVENT_ROW_OVERHEAD_BYTES + 1000);
    const groups = groupByBudget(Array.from({ length: 10 }, (_, i) => ({ seq: i + 1, size: 50 * MB })));
    expect(groups).toHaveLength(1);
  });

  it('caps the rows per group however small they are', () => {
    const groups = groupByBudget(Array.from({ length: EVENT_READ_MAX_ROWS * 2 + 1 }, (_, i) => ({ seq: i + 1, size: 10 })));
    expect(groups.map(g => g.length)).toEqual([EVENT_READ_MAX_ROWS, EVENT_READ_MAX_ROWS, 1]);
  });

  it('a single event larger than a custom budget still gets a group of its own', () => {
    expect(groupByBudget([{ seq: 1, size: 10 * MB }, { seq: 2, size: 10 }], MB).map(g => g.length)).toEqual([1, 1]);
  });
});

describe('chainedEventFromRow', () => {
  const row = {
    seq_no: '5', action_run_id: null, event_type: 'detail_viewed', actor_id: 'a', tool_name: 't',
    payload_hash: 'a'.repeat(64), payload_redacted: null, metadata: null, prev_event_hash: 'b'.repeat(64),
    event_hash: 'c'.repeat(64), hmac_key_id: '!oversized', created_at: new Date(), hash_version: 1,
  };
  it('an event over the size limit is unreadable (never verified)', () => {
    expect(chainedEventFromRow({ ...row, byte_size: String(AUDIT_EVENT_MAX_BYTES + 1) }).unreadable)
      .toMatch(/larger than the audit event size limit/);
  });
  it('one within it is read as usual', () => {
    expect(chainedEventFromRow({ ...row, byte_size: '100' }).unreadable).toBeUndefined();
    expect(chainedEventFromRow(row).unreadable).toBeUndefined();
  });
});

describe('no unbounded event read in src', () => {
  function files(dir: string): string[] {
    return readdirSync(dir).flatMap(f => {
      const p = join(dir, f);
      return statSync(p).isDirectory() ? files(p) : p.endsWith('.ts') ? [p] : [];
    });
  }
  /** SQL statements (template literals and quoted strings) that read audit_events. */
  function statements(src: string): string[] {
    const out: string[] = [];
    const lit = /`[^`]*`|'(?:[^'\\\n]|\\.){0,2000}'/g;
    for (const m of src.matchAll(lit)) {
      const s = m[0];
      if (/\bSELECT\b/i.test(s) && /\baudit_events\b/.test(s)) out.push(s);
    }
    return out;
  }

  it('selects payload_redacted, metadata and hmac_key_id only through eventColumns (or under a byte_size guard)', () => {
    const offenders: string[] = [];
    let seen = 0;
    for (const f of files(join(__dirname, '..', 'src'))) {
      for (const st of statements(readFileSync(f, 'utf8'))) {
        seen++;
        if (/\bbyte_size\s*<=/.test(st)) continue; // guarded in SQL
        const selectList = st.split(/\bFROM\b/i)[0] ?? '';
        if (/SELECT\s+\*|\b\w+\.\*/i.test(selectList) || /\b(payload_redacted|metadata|hmac_key_id)\b/.test(selectList)) {
          offenders.push(`${f.split('/src/')[1]}: ${st.slice(0, 120).replace(/\s+/g, ' ')}`);
        }
      }
    }
    expect(seen).toBeGreaterThan(15); // the scan does see the reads
    expect(offenders).toEqual([]);
    // and it would catch one
    expect(statements('const q = `SELECT * FROM audit_events WHERE x`;')).toHaveLength(1);
  });
});
