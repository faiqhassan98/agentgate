/**
 * Property: no value in an audit_events row makes a reader throw. A row that
 * can't be parsed or canonicalized is unverified, never an exception; a
 * genuine row verifies, and changing any one column of it makes it unverified.
 *
 * Rows are shaped as node-postgres returns them (SELECT *): seq_no as a string,
 * created_at as a Date (Invalid Date past the JS range) or ±Infinity, jsonb
 * already parsed (1e400 becomes Infinity; nesting as deep as Postgres allows).
 */
import fc from 'fast-check';
import {
  chainedEventFromRow, chainEvent, createChainVerifier, eventHashProblem, linkProblem, type ChainedEvent,
} from '../src/audit/chain';
import { lifecycleOf, metaOf } from '../src/audit/proof';
import { eventTimeAfter, MAX_FOLLOW_AHEAD_MS } from '../src/audit/writer';
import { bundleEventFromRow } from '../src/services/EvidenceService';
import { canonicalize } from '../src/audit/canonical';
import { makeKeyRing } from '../src/config';

const KEYS = makeKeyRing('poison-property-key-that-is-32-chars!');

function nest(depth: number, leaf: unknown, asArray: boolean): unknown {
  let v = leaf;
  for (let i = 0; i < depth; i++) v = asArray ? [v] : { a: v };
  return v;
}

const poisonJson: fc.Arbitrary<unknown> = fc.oneof(
  fc.jsonValue(),
  fc.constantFrom(Infinity, -Infinity, NaN, 1e308, -0, Number.MAX_SAFE_INTEGER + 2),
  fc.record({ correlation_id: fc.string(), n: fc.constantFrom(Infinity, -Infinity) }),
  fc.tuple(fc.integer({ min: 15, max: 3000 }), fc.boolean()).map(([d, arr]) => ({ correlation_id: 'x', d: nest(d, 1, arr) })),
  fc.constant(undefined),
  fc.constant(null),
);

const poisonTime: fc.Arbitrary<unknown> = fc.oneof(
  fc.date({ min: new Date(-8.64e15), max: new Date(8.64e15) }),
  fc.constantFrom(Infinity, -Infinity, NaN, new Date(NaN), '', 'infinity', 0),
  fc.string(),
);

const poisonSeq: fc.Arbitrary<unknown> = fc.oneof(
  fc.bigInt({ min: -(2n ** 63n), max: 2n ** 63n - 1n }).map(String),
  fc.integer({ min: 1, max: 1_000_000 }).map(String),
  fc.constantFrom('9007199254740993', '0', '-1', 'abc', '', '1e3'),
);

const hex64 = fc.string({ unit: fc.constantFrom(...'0123456789abcdef'), minLength: 64, maxLength: 64 });

const anyRow = fc.record({
  seq_no: poisonSeq,
  action_run_id: fc.oneof(fc.uuid(), fc.constant(null)),
  event_type: fc.oneof(fc.constantFrom('proposed', 'approved', 'executing', 'escalated', 'execution_claimed', 'circuit_tripped'), fc.string()),
  actor_id: fc.string(),
  tool_name: fc.string(),
  payload_hash: fc.string(),
  payload_redacted: poisonJson,
  metadata: poisonJson,
  prev_event_hash: fc.oneof(hex64, fc.string()),
  event_hash: fc.oneof(hex64, fc.string()),
  hmac_key_id: fc.oneof(fc.constantFrom('k1', '__proto__', 'constructor', 'toString', 'hasOwnProperty', ''), fc.string()),
  created_at: poisonTime,
  hash_version: fc.oneof(fc.integer(), fc.constantFrom(1, NaN, 2 ** 31, -(2 ** 31))),
});

type Row = Parameters<typeof chainedEventFromRow>[0];

/** Same stored value (as far as the HMAC'd content goes): skip those cases. */
function norm(v: unknown): string {
  if (v instanceof Date) return `d:${v.getTime()}`;
  if (v === undefined || v === null) return 'null';
  if (typeof v === 'number' && !Number.isFinite(v)) return `n:${v}`;
  return `${typeof v}:${JSON.stringify(v)}`;
}

/** A genuine event as node-postgres returns its row. */
function genuineRow(seqNo: number, prev: string, metadata: Record<string, unknown>, at: Date): Record<string, unknown> {
  const e = chainEvent({ actionRunId: '00000000-0000-4000-8000-000000000001', correlationId: 'c-1', eventType: 'approved', actorId: 'a', toolName: 't', payloadHash: 'p', metadata },
    { seqNo: seqNo - 1, eventHash: prev }, KEYS, at);
  return {
    seq_no: String(e.seqNo), action_run_id: e.actionRunId, event_type: e.eventType, actor_id: e.actorId, tool_name: e.toolName,
    payload_hash: e.payloadHash, payload_redacted: null, metadata: e.metadata, prev_event_hash: e.prevEventHash,
    event_hash: e.eventHash, hmac_key_id: e.hmacKeyId, created_at: new Date(e.createdAt), hash_version: e.hashVersion,
  };
}

describe('junk rows never make a reader throw', () => {
  it('parse, HMAC check, link check, verifier, lifecycle, evidence: total, and the junk is unverified', () => {
    fc.assert(fc.property(fc.array(anyRow, { minLength: 1, maxLength: 6 }), rows => {
      const events = rows.map(r => chainedEventFromRow(r as unknown as Row));
      for (const e of events) {
        expect(typeof e.createdAt).toBe('string');
        expect(eventHashProblem(e, KEYS)).not.toBeNull();
        metaOf(e);
        linkProblem(null, e);
      }
      for (let i = 1; i < events.length; i++) linkProblem(events[i - 1]!, events[i]!);
      const v = createChainVerifier(KEYS);
      v.feed(events);
      expect(v.finish()).toMatchObject({ valid: false });
      lifecycleOf(events);
      for (const r of rows) {
        const b = bundleEventFromRow(r as unknown as Row, KEYS);
        expect(b.unverified).toBe(true);
        // The bundle is canonicalized (and signed) with each event 5 levels deep.
        expect(() => canonicalize(b, 4)).not.toThrow();
      }
    }), { numRuns: 300 });
  });

  it('a genuine row verifies; changing any one column to a junk value makes it unverified', () => {
    const at = new Date('2026-06-01T12:00:00.123Z');
    const cols = Object.keys(genuineRow(5, 'a'.repeat(64), {}, at));
    fc.assert(fc.property(
      fc.constantFrom(...cols), anyRow, fc.dictionary(fc.string({ maxLength: 8 }), fc.jsonValue({ maxDepth: 3 })),
      (col, junk, metadata) => {
        const row = genuineRow(5, 'a'.repeat(64), metadata, at);
        expect(eventHashProblem(chainedEventFromRow(row as unknown as Row), KEYS)).toBeNull();
        const bad = { ...row, [col]: (junk as Record<string, unknown>)[col] };
        fc.pre(norm(bad[col]) !== norm(row[col]));
        expect(eventHashProblem(chainedEventFromRow(bad as unknown as Row), KEYS)).not.toBeNull();
      },
    ), { numRuns: 300 });
  });
});

describe('the writer takes no time from an unverified row', () => {
  const now = new Date('2026-06-01T12:00:00.000Z');

  it('junk head: always DB time, with an alert', () => {
    fc.assert(fc.property(anyRow, r => {
      const head = chainedEventFromRow(r as unknown as Row);
      const t = eventTimeAfter(now, head, KEYS);
      expect(t.at.getTime()).toBe(now.getTime());
      expect(t.alert?.step).toBe('audit_head_time_unverified');
    }), { numRuns: 300 });
  });

  it('genuine head: followed only up to MAX_FOLLOW_AHEAD_MS ahead of DB time; beyond that, DB time and an alert', () => {
    fc.assert(fc.property(fc.integer({ min: -86_400_000, max: 86_400_000 }), offset => {
      const headAt = new Date(now.getTime() + offset);
      const head = chainedEventFromRow(genuineRow(9, 'b'.repeat(64), {}, headAt) as unknown as Row);
      const t = eventTimeAfter(now, head, KEYS);
      if (offset <= 0) {
        expect(t.at.getTime()).toBe(now.getTime());
        expect(t.alert).toBeUndefined();
      } else if (offset <= MAX_FOLLOW_AHEAD_MS) {
        expect(t.at.getTime()).toBe(headAt.getTime());
        expect(t.alert).toBeUndefined();
      } else {
        expect(t.at.getTime()).toBe(now.getTime());
        expect(t.alert?.step).toBe('audit_clock_skew');
      }
    }), { numRuns: 300 });
  });

  it('no head event (empty chain): DB time', () => {
    expect(eventTimeAfter(now, null, KEYS)).toEqual({ at: now });
  });
});

/** Readers' helpers used across the code: typed so a refactor can't drop the guarantee. */
export type _Check = ChainedEvent;
