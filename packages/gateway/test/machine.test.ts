import { transition, RunSnapshot } from '../src/state-machine/machine';
import { ReasonCode } from '../src/errors/codes';

const T0 = new Date('2026-01-01T00:00:00Z');
const TTL = new Date('2026-01-01T00:05:00Z');
const pending = (p: Partial<RunSnapshot> = {}): RunSnapshot => ({
  state: 'pending_approval', actorId: 'agent-1', payloadHash: 'h1',
  ttlExpiresAt: TTL, approvedBy: null, autoAllowed: false, ...p,
});

describe('state machine', () => {
  it('policy outcomes from proposed', () => {
    const p = pending({ state: 'proposed' });
    expect(transition(p, { type: 'policy_allow' })).toMatchObject({ ok: true, next: { state: 'executing', autoAllowed: true } });
    expect(transition(p, { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION })).toMatchObject({ ok: true, next: { state: 'pending_approval' } });
    expect(transition(p, { type: 'policy_block', reason: ReasonCode.BLOCKED_DESTRUCTIVE })).toMatchObject({ ok: true, next: { state: 'blocked' }, reason: ReasonCode.BLOCKED_DESTRUCTIVE });
  });

  it('approves within TTL with matching hash', () => {
    const r = transition(pending(), { type: 'approve', approverId: 'human-1', payloadHash: 'h1', now: T0 });
    expect(r).toMatchObject({ ok: true, next: { state: 'approved', approvedBy: 'human-1' } });
  });

  it('forbids self-approval', () => {
    expect(transition(pending(), { type: 'approve', approverId: 'agent-1', payloadHash: 'h1', now: T0 }))
      .toEqual({ ok: false, reason: ReasonCode.SELF_APPROVAL_FORBIDDEN });
  });

  it('approval after TTL expires the run', () => {
    expect(transition(pending(), { type: 'approve', approverId: 'human-1', payloadHash: 'h1', now: TTL }))
      .toMatchObject({ ok: true, next: { state: 'expired' }, reason: ReasonCode.APPROVAL_EXPIRED });
  });

  it('payload hash mismatch rejects', () => {
    expect(transition(pending(), { type: 'approve', approverId: 'human-1', payloadHash: 'h2', now: T0 }))
      .toMatchObject({ ok: true, next: { state: 'rejected' }, reason: ReasonCode.PAYLOAD_HASH_MISMATCH });
  });

  it('expire before TTL is refused', () => {
    expect(transition(pending(), { type: 'expire', now: T0 }).ok).toBe(false);
  });

  it('execution refuses a swapped payload', () => {
    expect(transition(pending({ state: 'approved', approvedBy: 'human-1' }), { type: 'start_execution', payloadHash: 'evil' }))
      .toMatchObject({ ok: true, next: { state: 'failed' }, reason: ReasonCode.PAYLOAD_HASH_MISMATCH });
  });

  it('catalog_mismatch in pending_approval transitions to failed with CATALOG_CHANGED', () => {
    const r = transition(pending(), { type: 'catalog_mismatch' });
    expect(r).toMatchObject({ ok: true, next: { state: 'failed' }, reason: ReasonCode.CATALOG_CHANGED });
  });

  it('catalog_mismatch on proposed state → INVALID_TRANSITION', () => {
    expect(transition(pending({ state: 'proposed' }), { type: 'catalog_mismatch' }))
      .toEqual({ ok: false, reason: ReasonCode.INVALID_TRANSITION });
  });

  it.each(['executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown'] as const)('terminal %s never transitions via execution_succeeded (except outcome_unknown late result)', s => {
    if (s === 'outcome_unknown') {
      expect(transition(pending({ state: s }), { type: 'execution_succeeded' }))
        .toMatchObject({ ok: true, next: { state: 'executed' } });
    } else {
      expect(transition(pending({ state: s }), { type: 'execution_succeeded' }))
        .toEqual({ ok: false, reason: ReasonCode.INVALID_TRANSITION });
    }
  });

  it('executing + mark_stale → outcome_unknown', () => {
    const r = transition(pending({ state: 'executing' }), { type: 'mark_stale' });
    expect(r).toMatchObject({ ok: true, next: { state: 'outcome_unknown' }, auditEvent: 'outcome_unknown' });
  });

  it('mark_stale on non-executing states → INVALID_TRANSITION', () => {
    for (const s of ['proposed', 'pending_approval', 'approved'] as const) {
      expect(transition(pending({ state: s }), { type: 'mark_stale' }))
        .toEqual({ ok: false, reason: ReasonCode.INVALID_TRANSITION });
    }
  });

  it('executing + execution_outcome_unknown → outcome_unknown with EXECUTION_OUTCOME_UNKNOWN', () => {
    const r = transition(pending({ state: 'executing' }), { type: 'execution_outcome_unknown' });
    expect(r).toMatchObject({
      ok: true, next: { state: 'outcome_unknown' }, auditEvent: 'outcome_unknown',
      reason: ReasonCode.EXECUTION_OUTCOME_UNKNOWN,
    });
  });

  it('execution_outcome_unknown is only valid from executing', () => {
    for (const s of ['proposed', 'pending_approval', 'approved', 'executed', 'failed', 'blocked',
      'rejected', 'expired', 'outcome_unknown'] as const) {
      expect(transition(pending({ state: s }), { type: 'execution_outcome_unknown' }))
        .toEqual({ ok: false, reason: ReasonCode.INVALID_TRANSITION });
    }
  });

  it('outcome_unknown + execution_succeeded → executed (late)', () => {
    const r = transition(pending({ state: 'outcome_unknown' }), { type: 'execution_succeeded' });
    expect(r).toMatchObject({ ok: true, next: { state: 'executed' }, auditEvent: 'executed' });
  });

  it('outcome_unknown + execution_failed → failed (late)', () => {
    const r = transition(pending({ state: 'outcome_unknown' }), { type: 'execution_failed', error: 'timeout' });
    expect(r).toMatchObject({ ok: true, next: { state: 'failed' }, reason: ReasonCode.EXECUTION_FAILED });
  });

  it('outcome_unknown + approve → INVALID_TRANSITION', () => {
    expect(transition(pending({ state: 'outcome_unknown' }), { type: 'approve', approverId: 'human-1', payloadHash: 'h1', now: T0 }))
      .toEqual({ ok: false, reason: ReasonCode.INVALID_TRANSITION });
  });

  it('outcome_unknown + expire → INVALID_TRANSITION', () => {
    expect(transition(pending({ state: 'outcome_unknown' }), { type: 'expire', now: T0 }))
      .toEqual({ ok: false, reason: ReasonCode.INVALID_TRANSITION });
  });
});
