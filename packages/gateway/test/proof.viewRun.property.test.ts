/**
 * Property (Stage 2 read paths and decisions): a run's state, decision, quorum
 * votes and binding-hash strikes come only from events whose own HMAC
 * verifies. Junk events (any type, anywhere in the run, made by the database
 * login without the audit key) change none of them; the run row is only an
 * index, and every way it differs from the chain is reported as a mismatch.
 */
import fc from 'fast-check';
import { chainEvent, type ChainedEvent } from '../src/audit/chain';
import { ChainProof, viewRun, type RunView, type ViewRow } from '../src/audit/proof';
import { makeKeyRing } from '../src/config';
import { ReasonCode } from '../src/errors/codes';

const KEYS = makeKeyRing('viewrun-property-key-that-is-32-chars');
const RUN_ID = '00000000-0000-4000-8000-0000000000aa';
const CID = '11111111-1111-4111-8111-111111111111';
const AGENT = 'agent-1';
const TOOL = 'create_pull_request';
const HASH = 'a'.repeat(64);
const TTL = '2026-12-31T00:00:00.000Z';
const APPROVERS = ['appr-a', 'appr-b', 'appr-c', AGENT];

type Infer<A> = A extends fc.Arbitrary<infer T> ? T : never;
type Step = { type: string; actor: string; metadata: Record<string, unknown>; payloadHash?: string; junk: boolean };

/** The genuine run: proposed, escalated, then votes and strikes while pending, then maybe a decision. */
const genuine = fc.record({
  quorum: fc.integer({ min: 1, max: 3 }),
  pending: fc.array(fc.record({
    kind: fc.constantFrom('quorum_vote', 'approval_hash_mismatch'),
    actor: fc.constantFrom(...APPROVERS),
    otherHash: fc.boolean(),
  }), { maxLength: 6 }),
  decision: fc.constantFrom('none', 'approved', 'rejected', 'rejected_mismatch', 'expired'),
  executed: fc.boolean(),
});

/** Junk: any event type and plausible metadata, inserted at any position. */
const junkStep = fc.record({
  at: fc.nat(),
  type: fc.constantFrom('proposed', 'escalated', 'quorum_vote', 'approval_hash_mismatch', 'approved', 'rejected', 'expired', 'executing', 'executed', 'failed'),
  actor: fc.constantFrom(...APPROVERS, 'attacker'),
  from: fc.constantFrom('proposed', 'pending_approval', 'approved', 'executing'),
  to: fc.constantFrom('pending_approval', 'approved', 'rejected', 'expired', 'executing', 'executed', 'failed'),
});

function genuineSteps(g: Infer<typeof genuine>): Step[] {
  const steps: Step[] = [
    { type: 'proposed', actor: AGENT, junk: false, metadata: {
      idempotency_key: 'idem-1', action_class: 'write', risk_tier: g.quorum > 1 ? 3 : 2, catalog_version: 'cat',
      ttl_expires_at: TTL, quorum_threshold: g.quorum } },
    { type: 'escalated', actor: 'system', junk: false, metadata: { from: 'proposed', to: 'pending_approval', reason: ReasonCode.ESCALATED_WRITE_ACTION } },
  ];
  for (const p of g.pending) {
    steps.push({ type: p.kind, actor: p.actor, junk: false, metadata: { approver_id: p.actor }, payloadHash: p.otherHash ? 'b'.repeat(64) : HASH });
  }
  if (g.decision === 'approved') {
    steps.push({ type: 'approved', actor: 'appr-a', junk: false, metadata: { from: 'pending_approval', to: 'approved', reason: null } });
    if (g.executed) {
      steps.push({ type: 'executing', actor: 'system', junk: false, metadata: { from: 'approved', to: 'executing', reason: null } });
      steps.push({ type: 'executed', actor: 'system', junk: false, metadata: { from: 'executing', to: 'executed', reason: null } });
    }
  } else if (g.decision === 'rejected') {
    steps.push({ type: 'rejected', actor: 'appr-b', junk: false, metadata: { from: 'pending_approval', to: 'rejected', reason: ReasonCode.REJECTED_BY_APPROVER } });
  } else if (g.decision === 'rejected_mismatch') {
    steps.push({ type: 'rejected', actor: 'appr-c', junk: false, metadata: { from: 'pending_approval', to: 'rejected', reason: ReasonCode.PAYLOAD_HASH_MISMATCH } });
  } else if (g.decision === 'expired') {
    steps.push({ type: 'expired', actor: 'system', junk: false, metadata: { from: 'pending_approval', to: 'expired', reason: ReasonCode.APPROVAL_EXPIRED } });
  }
  return steps;
}

function withJunk(steps: Step[], junk: Array<Infer<typeof junkStep>>): Step[] {
  const out = [...steps];
  for (const j of junk) {
    // Never before the genuine proposal: a junk row can't come before the run's first event.
    const at = 1 + (j.at % out.length);
    out.splice(at, 0, { type: j.type, actor: j.actor, junk: true,
      metadata: { from: j.from, to: j.to, reason: ReasonCode.REJECTED_BY_APPROVER, approver_id: j.actor } });
  }
  return out;
}

/** Writes the steps as chained events; junk ones get a hash the audit key never made. */
function chainOf(steps: Step[]): ChainedEvent[] {
  let head = { seqNo: 100, eventHash: '0'.repeat(64) };
  let t = Date.parse('2026-06-01T00:00:00Z');
  return steps.map(s => {
    let e = chainEvent({
      actionRunId: RUN_ID, correlationId: CID, eventType: s.type as ChainedEvent['eventType'], actorId: s.actor, toolName: TOOL,
      payloadHash: s.payloadHash ?? HASH, metadata: s.metadata,
    }, head, KEYS, new Date(t += 1000));
    if (s.junk) e = { ...e, eventHash: 'f'.repeat(64) };
    head = { seqNo: e.seqNo, eventHash: e.eventHash };
    return e;
  });
}

function rowFor(view: { state: string; approvedBy: string | null }, quorum: number): ViewRow {
  return {
    id: RUN_ID, correlation_id: CID, actor_id: AGENT, idempotency_key: 'idem-1', tool_name: TOOL, action_class: 'write',
    risk_tier: quorum > 1 ? 3 : 2, catalog_version: 'cat', payload_hash: HASH, ttl_expires_at: new Date(TTL), quorum_threshold: quorum,
    current_state: view.state, approved_by: view.approvedBy,
  };
}

const chain = () => new ChainProof({} as never, KEYS, { step: 'property' });

/** What a reader can see of a view. */
function summary(v: RunView) {
  return {
    state: v.state,
    decision: v.decision?.seqNo ?? null,
    approved: v.approved?.actorId ?? null,
    votes: v.votes.map(e => e.actorId),
    strikes: v.strikes.map(e => e.seqNo),
  };
}

describe('viewRun', () => {
  it('junk events change nothing a reader or a decision sees', () => {
    fc.assert(fc.property(genuine, fc.array(junkStep, { maxLength: 8 }), (g, junk) => {
      const steps = genuineSteps(g);
      const clean = chainOf(steps);
      const expected = viewRun(chain(), rowFor({ state: 'proposed', approvedBy: null }, g.quorum), clean, 0);

      const dirty = chainOf(withJunk(steps, junk));
      const row = rowFor({ state: expected.state, approvedBy: expected.approved?.actorId ?? null }, g.quorum);
      const seen = viewRun(chain(), row, dirty, 0);
      // Same events, but junk shifted their sequence numbers: compare by position among the genuine ones.
      const genuineSeqs = dirty.filter((_, i) => !withJunk(steps, junk)[i]!.junk).map(e => e.seqNo);
      const cleanSeqs = clean.map(e => e.seqNo);
      const remap = (n: number | null) => (n === null ? null : cleanSeqs[genuineSeqs.indexOf(n)]!);
      const s = summary(seen);
      expect({ ...s, decision: remap(s.decision), strikes: s.strikes.map(remap) }).toEqual(summary(expected));
      expect(seen.mismatches).toEqual([]);
    }), { numRuns: 300 });
  });

  it('votes: verified, for the proposed payload, not the proposer, one per approver, only while pending', () => {
    fc.assert(fc.property(genuine, g => {
      const steps = genuineSteps(g);
      const v = viewRun(chain(), rowFor({ state: 'proposed', approvedBy: null }, g.quorum), chainOf(steps), 0);
      const expectedVotes: string[] = [];
      for (const p of g.pending) {
        if (p.kind !== 'quorum_vote' || p.otherHash || p.actor === AGENT || expectedVotes.includes(p.actor)) continue;
        expectedVotes.push(p.actor);
      }
      expect(v.votes.map(e => e.actorId)).toEqual(expectedVotes);
      expect(v.strikes).toHaveLength(g.pending.filter(p => p.kind === 'approval_hash_mismatch').length);
    }), { numRuns: 300 });
  });

  it('the row is only an index: a state or approver it shows that the chain does not is a mismatch, and the chain wins', () => {
    fc.assert(fc.property(genuine, fc.constantFrom('proposed', 'pending_approval', 'approved', 'rejected', 'expired', 'executed', 'failed'),
      fc.constantFrom(null, 'appr-a', 'appr-z'), (g, rowState, rowApprover) => {
        const clean = chainOf(genuineSteps(g));
        const truth = viewRun(chain(), rowFor({ state: 'proposed', approvedBy: null }, g.quorum), clean, 0);
        const v = viewRun(chain(), rowFor({ state: rowState, approvedBy: rowApprover }, g.quorum), clean, 0);
        expect(v.state).toBe(truth.state);
        expect(v.mismatches.includes('current_state')).toBe(rowState !== truth.state);
        expect(v.mismatches.includes('approved_by')).toBe(rowApprover !== (truth.approved?.actorId ?? null));
      }), { numRuns: 300 });
  });
});
