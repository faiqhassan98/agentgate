/**
 * The lifecycle replay the executor's proof relies on (src/audit/proof.ts).
 * Property tests: the table matches the pure state machine; every legal path
 * replays to its last state; any corruption of a path is caught.
 */
import fc from 'fast-check';
import { EVENT_FOR_STATE, LIFECYCLE, lifecycleOf, type LifecycleEvent } from '../src/audit/proof';
import { transition, type Event, type RunSnapshot, type State } from '../src/state-machine/machine';
import { ReasonCode } from '../src/errors/codes';

const STATES = Object.keys(LIFECYCLE) as State[];

const NOW = new Date('2026-06-01T00:00:00Z');
const EVENTS: Event[] = [
  { type: 'policy_allow' },
  { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  { type: 'policy_block', reason: ReasonCode.BLOCKED_DESTRUCTIVE },
  { type: 'approve', approverId: 'appr', payloadHash: 'h', now: NOW },
  { type: 'approve', approverId: 'appr', payloadHash: 'other', now: NOW },
  { type: 'approve', approverId: 'agent', payloadHash: 'h', now: NOW },
  { type: 'reject', approverId: 'appr' },
  { type: 'expire', now: new Date('2027-01-01T00:00:00Z') },
  { type: 'start_execution', payloadHash: 'h' },
  { type: 'start_execution', payloadHash: 'other' },
  { type: 'execution_succeeded' },
  { type: 'execution_failed', error: 'x' },
  { type: 'catalog_mismatch' },
  { type: 'mark_stale' },
  { type: 'execution_outcome_unknown' },
];

const snap = (state: State, ttl: Date = new Date('2026-12-01T00:00:00Z')): RunSnapshot => ({
  state, actorId: 'agent', payloadHash: 'h', ttlExpiresAt: ttl, approvedBy: null, autoAllowed: false,
});

describe('LIFECYCLE matches the state machine', () => {
  it('every transition the machine makes is in the table, with the event type the proof expects', () => {
    fc.assert(fc.property(fc.constantFrom(...STATES), fc.constantFrom(...EVENTS), (state, ev) => {
      const r = transition(snap(state), ev);
      if (!r.ok) return;
      expect(LIFECYCLE[state]).toContain(r.next.state);
      expect(r.auditEvent).toBe(EVENT_FOR_STATE[r.next.state]);
    }), { numRuns: 500 });
  });

  it('every transition in the table is one the machine can make', () => {
    for (const from of STATES) {
      for (const to of LIFECYCLE[from]) {
        const reachable = EVENTS.some(ev => {
          const r = transition(snap(from), ev);
          return r.ok && r.next.state === to;
        });
        expect({ from, to, reachable }).toEqual({ from, to, reachable: true });
      }
    }
  });
});

/** A random legal path from 'proposed', as audit events. */
const legalPath = fc.array(fc.nat(), { maxLength: 6 }).map(choices => {
  const events: LifecycleEvent[] = [{ seqNo: 1, eventType: 'proposed', metadata: {} }];
  let state: State = 'proposed';
  let seq = 1;
  for (const c of choices) {
    const next: readonly State[] = LIFECYCLE[state];
    if (next.length === 0) break;
    const to: State = next[c % next.length]!;
    // Unrelated events in between are skipped by the replay.
    if (c % 3 === 0) events.push({ seqNo: ++seq, eventType: 'detail_viewed', metadata: { from: 'x', to: 'y' } });
    events.push({ seqNo: ++seq, eventType: EVENT_FOR_STATE[to], metadata: { from: state, to } });
    state = to;
  }
  return { events, state };
});

describe('lifecycleOf', () => {
  it('replays any legal path to its last state, in any input order', () => {
    fc.assert(fc.property(legalPath, fc.boolean(), ({ events, state }, reverse) => {
      const input = reverse ? [...events].reverse() : events;
      const r = lifecycleOf(input);
      expect(r).toMatchObject({ ok: true, state });
    }), { numRuns: 500 });
  });

  it('refuses a path with a transition event removed (unless it was the last one)', () => {
    fc.assert(fc.property(legalPath, fc.nat(), ({ events }, k) => {
      const steps = events.filter(e => e.eventType !== 'detail_viewed');
      if (steps.length < 3) return;
      const drop = 1 + (k % (steps.length - 2)); // not the proposal, not the last
      const victim = steps[drop]!;
      const r = lifecycleOf(events.filter(e => e !== victim));
      expect(r.ok).toBe(false);
    }), { numRuns: 500 });
  });

  it('refuses a path whose "from" was changed', () => {
    fc.assert(fc.property(legalPath, fc.nat(), fc.constantFrom(...STATES), ({ events }, k, wrong) => {
      const steps = events.filter(e => e.eventType !== 'detail_viewed' && e.eventType !== 'proposed');
      if (steps.length === 0) return;
      const i = k % steps.length;
      const m = steps[i]!.metadata as Record<string, unknown>;
      if (m['from'] === wrong) return;
      const changed = events.map(e => (e === steps[i] ? { ...e, metadata: { ...m, from: wrong } } : e));
      expect(lifecycleOf(changed).ok).toBe(false);
    }), { numRuns: 500 });
  });

  it('refuses a transition event of the wrong type', () => {
    fc.assert(fc.property(legalPath, fc.nat(), fc.constantFrom(...Object.values(EVENT_FOR_STATE)), ({ events }, k, type) => {
      const steps = events.filter(e => e.eventType !== 'detail_viewed' && e.eventType !== 'proposed');
      if (steps.length === 0) return;
      const i = k % steps.length;
      if (steps[i]!.eventType === type) return;
      const changed = events.map(e => (e === steps[i] ? { ...e, eventType: type } : e));
      expect(lifecycleOf(changed).ok).toBe(false);
    }), { numRuns: 500 });
  });

  it('refuses no proposal, two proposals, or a forged approval with no escalation', () => {
    expect(lifecycleOf([]).ok).toBe(false);
    expect(lifecycleOf([{ seqNo: 1, eventType: 'escalated', metadata: { from: 'proposed', to: 'pending_approval' } }]).ok).toBe(false);
    expect(lifecycleOf([{ seqNo: 1, eventType: 'proposed' }, { seqNo: 2, eventType: 'proposed' }]).ok).toBe(false);
    expect(lifecycleOf([
      { seqNo: 1, eventType: 'proposed' },
      { seqNo: 2, eventType: 'approved', metadata: { from: 'pending_approval', to: 'approved' } },
    ]).ok).toBe(false);
  });

  it('the state forged by a row UPDATE never matches the replayed state', () => {
    // The chain of a pending run, whatever the row says.
    const r = lifecycleOf([
      { seqNo: 1, eventType: 'proposed' },
      { seqNo: 2, eventType: 'escalated', metadata: { from: 'proposed', to: 'pending_approval' } },
    ]);
    expect(r).toMatchObject({ ok: true, state: 'pending_approval' });
  });
});
