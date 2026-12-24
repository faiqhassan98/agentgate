import fc from 'fast-check';
import { transition, Event, RunSnapshot, State, TERMINAL_STATES } from '../src/state-machine/machine';
import { ReasonCode } from '../src/errors/codes';

const T0 = Date.UTC(2026, 0, 1);
const TTL = T0 + 5 * 60_000;
const HASH = 'h-approved';

const arbEvent: fc.Arbitrary<Event> = fc.oneof(
  fc.constant<Event>({ type: 'policy_allow' }),
  fc.constant<Event>({ type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }),
  fc.constant<Event>({ type: 'policy_block', reason: ReasonCode.BLOCKED_DESTRUCTIVE }),
  fc.record({ approverId: fc.constantFrom('agent-1', 'human-1'), payloadHash: fc.constantFrom(HASH, 'h-other'),
    t: fc.integer({ min: T0, max: TTL + 60_000 }) })
    .map(({ approverId, payloadHash, t }): Event => ({ type: 'approve', approverId, payloadHash, now: new Date(t) })),
  fc.constant<Event>({ type: 'reject', approverId: 'human-1' }),
  fc.integer({ min: T0, max: TTL + 60_000 }).map((t): Event => ({ type: 'expire', now: new Date(t) })),
  fc.constantFrom(HASH, 'h-other').map((payloadHash): Event => ({ type: 'start_execution', payloadHash })),
  fc.constant<Event>({ type: 'execution_succeeded' }),
  fc.constant<Event>({ type: 'execution_failed', error: 'boom' }),
  fc.constant<Event>({ type: 'catalog_mismatch' }),
  fc.constant<Event>({ type: 'mark_stale' }),
  fc.constant<Event>({ type: 'execution_outcome_unknown' }),
);

describe('state machine invariants (property-based)', () => {
  it('holds for any random event sequence', () => {
    fc.assert(fc.property(fc.array(arbEvent, { maxLength: 30 }), events => {
      let run: RunSnapshot = { state: 'proposed', actorId: 'agent-1', payloadHash: HASH,
        ttlExpiresAt: new Date(TTL), approvedBy: null, autoAllowed: false };
      let executions = 0;
      let reachedTerminal: State | null = null;

      for (const ev of events) {
        const before = run;
        const r = transition(run, ev);

        // 1. Terminal states never transition again, EXCEPT outcome_unknown accepts late execution results.
        if (TERMINAL_STATES.has(before.state)) {
          if (before.state === 'outcome_unknown' &&
              (ev.type === 'execution_succeeded' || ev.type === 'execution_failed')) {
            // Late results are allowed — handled below.
          } else {
            expect(r.ok).toBe(false); continue;
          }
        }
        if (!r.ok) continue;
        run = r.next;

        // 2. Reaching executing requires deterministic allow, or human approval with the bound hash.
        if (run.state === 'executing' && before.state !== 'executing') {
          executions++;
          const viaAuto = before.state === 'proposed' && run.autoAllowed;
          const viaHuman = before.state === 'approved' && before.approvedBy !== null
            && before.approvedBy !== before.actorId
            && ev.type === 'start_execution' && ev.payloadHash === before.payloadHash;
          expect(viaAuto || viaHuman).toBe(true);
        }
        // 2b. outcome_unknown is only ever entered from executing.
        if (run.state === 'outcome_unknown' && before.state !== 'outcome_unknown')
          expect(before.state).toBe('executing');
        // 3. Nobody approves their own action.
        if (run.approvedBy !== null) expect(run.approvedBy).not.toBe(run.actorId);
        // 4. Approval only happens before TTL.
        if (run.state === 'approved' && before.state === 'pending_approval' && ev.type === 'approve')
          expect(ev.now.getTime()).toBeLessThan(TTL);

        // Track first hard-terminal state (outcome_unknown doesn't lock the run — late results can follow).
        if (TERMINAL_STATES.has(run.state) && run.state !== 'outcome_unknown') reachedTerminal ??= run.state;
      }
      // 5. One run executes at most once (idempotency at the state level).
      expect(executions).toBeLessThanOrEqual(1);
      if (reachedTerminal) expect(run.state).toBe(reachedTerminal);
    }), { numRuns: 5000 });
  });
});
