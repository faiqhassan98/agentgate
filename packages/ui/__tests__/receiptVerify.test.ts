// @vitest-environment node
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { webcrypto } from 'node:crypto';
import { canonicalize } from '@/lib/canonical';
import { isStoredReceipt, receiptOrigin, verifyEd25519, verifyReceipt, type ApprovalReceipt, type AuditLink, type RunFacts, type StoredReceipt } from '@/lib/receiptVerify';
import type { ReceiptKey } from '@/lib/system';

// Shared with the gateway (gateway/test/receipt-vectors.test.ts), signed by the
// gateway's own signer: the browser canonical form and verifier must agree.
interface Vector { name: string; valid: boolean; receipt: ApprovalReceipt; canonical: string; signature: string }
const file = JSON.parse(readFileSync(join(__dirname, '..', '..', 'gateway', 'test', 'fixtures', 'receipt-vectors.json'), 'utf8')) as {
  key: { key_id: string; public_key_pem: string }; vectors: Vector[];
};
const subtle = webcrypto.subtle as unknown as SubtleCrypto;
const KEYS: ReceiptKey[] = [{ id: file.key.key_id, public_key_pem: file.key.public_key_pem, active: true }];
const vector = (name: string) => file.vectors.find(v => v.name === name)!;
const stored = (v: Vector): StoredReceipt => ({ receipt: v.receipt, signature: v.signature });

/** The run's audit trail as the panel loads it, with the receipt's decision event in place. */
function trailFor(r: ApprovalReceipt): AuditLink[] {
  return [
    { seq_no: r.audit_seq_no - 2, event_type: 'proposed', event_hash: 'a'.repeat(64) },
    { seq_no: r.audit_seq_no - 1, event_type: 'escalated', event_hash: 'b'.repeat(64) },
    { seq_no: r.audit_seq_no, event_type: r.decision, event_hash: r.audit_event_hash },
  ];
}

/** The run as GET /runs (plus its loaded audit trail) would describe the receipt's own run. */
function runFor(r: ApprovalReceipt, over: Partial<RunFacts> = {}): RunFacts {
  return {
    correlation_id: r.correlation_id, current_state: r.decision === 'rejected' ? 'rejected' : 'executed',
    payload_hash: r.binding_hash, decided_by: r.approver_id, audit_events: trailFor(r), ...over,
  };
}

describe('canonicalize matches the gateway byte for byte', () => {
  it.each(file.vectors.map(v => [v.name, v] as const))('%s', (_n, v) => {
    expect(canonicalize(v.receipt)).toBe(v.canonical);
  });

  it('same rules as the gateway for edge values', () => {
    expect(canonicalize({ b: undefined, a: [1, 'x', null, true], c: { z: 1, y: -0.5 } })).toBe('{"a":[1,"x",null,true],"c":{"y":-0.5,"z":1}}');
    expect(canonicalize(new Date('2026-12-26T12:00:00Z'))).toBe('"2026-12-26T12:00:00.000Z"');
    expect(() => canonicalize(Number.NaN)).toThrow();
    expect(() => canonicalize(Infinity)).toThrow();
    expect(() => canonicalize(() => 1)).toThrow();
    let deep: unknown = 1;
    for (let i = 0; i < 22; i++) deep = [deep];
    expect(() => canonicalize(deep)).toThrow(/depth/);
  });
});

describe('Ed25519 in WebCrypto agrees with the gateway signer', () => {
  it.each(file.vectors.map(v => [v.name, v] as const))('%s', async (_n, v) => {
    expect(await verifyEd25519(file.key.public_key_pem, v.canonical, v.signature, subtle)).toBe(v.valid ? 'pass' : 'fail');
  });

  it('a malformed signature fails, it doesn’t throw', async () => {
    const v = vector('approved');
    for (const sig of ['', '!!!', 'abc', v.signature.slice(0, 40)]) {
      expect(await verifyEd25519(file.key.public_key_pem, v.canonical, sig, subtle)).toBe('fail');
    }
  });

  it('no WebCrypto, or no Ed25519 in it → unavailable (never pass or fail)', async () => {
    const v = vector('approved');
    expect(await verifyEd25519(file.key.public_key_pem, v.canonical, v.signature, null)).toBe('unavailable');
    const noEd = { importKey: async () => { throw new DOMException('Unrecognized name', 'NotSupportedError'); } } as unknown as SubtleCrypto;
    expect(await verifyEd25519(file.key.public_key_pem, v.canonical, v.signature, noEd)).toBe('unavailable');
    const verifyUnsupported = {
      importKey: subtle.importKey.bind(subtle),
      verify: async () => { throw new DOMException('no', 'NotSupportedError'); },
    } as unknown as SubtleCrypto;
    expect(await verifyEd25519(file.key.public_key_pem, v.canonical, v.signature, verifyUnsupported)).toBe('unavailable');
  });
});

describe('verifyReceipt', () => {
  it.each(file.vectors.filter(v => v.valid).map(v => [v.name, v] as const))('%s: verified, every check passes', async (_n, v) => {
    const res = await verifyReceipt(stored(v), KEYS, runFor(v.receipt), subtle);
    expect(res.overall).toBe('verified');
    expect(res.checks.map(c => [c.id, c.status])).toEqual([
      ['signature', 'pass'], ['run_id', 'pass'], ['binding_hash', 'pass'], ['decision', 'pass'], ['audit_event', 'pass'], ['approver', 'pass'],
    ]);
    expect(res.key?.id).toBe('k1');
  });

  it.each(file.vectors.filter(v => !v.valid).map(v => [v.name, v] as const))('%s: failed on the signature', async (_n, v) => {
    const res = await verifyReceipt(stored(v), KEYS, runFor(vector('approved').receipt), subtle);
    expect(res.overall).toBe('failed');
    expect(res.checks.find(c => c.id === 'signature')!.status).toBe('fail');
  });

  it('a validly signed receipt for another run, hash, decision or approver fails', async () => {
    const v = vector('approved');
    for (const [over, id] of [
      [{ correlation_id: '00000000-0000-4000-8000-000000000001' }, 'run_id'],
      [{ payload_hash: 'e'.repeat(64) }, 'binding_hash'],
      [{ current_state: 'rejected' }, 'decision'],
      [{ decided_by: 'approver-999' }, 'approver'],
    ] as const) {
      const res = await verifyReceipt(stored(v), KEYS, runFor(v.receipt, over), subtle);
      expect(res.overall).toBe('failed');
      expect(res.checks.find(c => c.id === 'signature')!.status).toBe('pass');
      expect(res.checks.find(c => c.id === id)!.status).toBe('fail');
    }
  });

  it('approved runs in any later state expect an "approved" receipt', async () => {
    const v = vector('approved');
    for (const state of ['approved', 'executing', 'executed', 'failed', 'outcome_unknown']) {
      expect((await verifyReceipt(stored(v), KEYS, runFor(v.receipt, { current_state: state }), subtle)).overall).toBe('verified');
    }
  });

  it('no Ed25519 here → can’t verify (not verified, not failed), and run checks still run', async () => {
    const v = vector('approved');
    const res = await verifyReceipt(stored(v), KEYS, runFor(v.receipt), null);
    expect(res.overall).toBe('cant_verify');
    expect(res.checks.find(c => c.id === 'signature')!.status).toBe('unavailable');
    expect(res.checks.find(c => c.id === 'run_id')!.status).toBe('pass');
  });

  it('a tampered receipt still fails on the run checks even where the signature can’t be checked', async () => {
    const v = vector('tampered_binding_hash');
    const res = await verifyReceipt(stored(v), KEYS, runFor(vector('approved').receipt), null);
    expect(res.overall).toBe('failed');
  });

  it('key not published (any more) → can’t verify, and says that alone isn’t tampering', async () => {
    const v = vector('approved');
    const res = await verifyReceipt(stored(v), [{ ...KEYS[0]!, id: 'k2' }], runFor(v.receipt), subtle);
    expect(res.overall).toBe('cant_verify');
    expect(res.key).toBeNull();
    expect(res.checks[0]!.detail).toMatch(/doesn’t mean the receipt was changed/);
  });

  it('no binding hash in the run list → not checked, so not "verified"', async () => {
    const v = vector('approved');
    const res = await verifyReceipt(stored(v), KEYS, runFor(v.receipt, { payload_hash: undefined }), subtle);
    expect(res.checks.find(c => c.id === 'binding_hash')!.status).toBe('not_checked');
    expect(res.overall).toBe('cant_verify');
  });

  it('a receipt the canonical form rejects fails instead of throwing', async () => {
    const v = vector('approved');
    const bad = { ...v.receipt, audit_seq_no: Number.NaN };
    const res = await verifyReceipt({ receipt: bad, signature: v.signature }, KEYS, runFor(v.receipt), subtle);
    expect(res.overall).toBe('failed');
  });
});

describe('verifyReceipt: the receipt’s audit event against this run’s trail', () => {
  const v = vector('approved');
  const r = v.receipt;
  const auditCheck = async (audit_events: AuditLink[] | null | undefined) => {
    const res = await verifyReceipt(stored(v), KEYS, runFor(r, { audit_events }), subtle);
    return { res, check: res.checks.find(c => c.id === 'audit_event')! };
  };

  it('matching seq_no, event type and event hash: pass', async () => {
    const { res, check } = await auditCheck(trailFor(r));
    expect(check.status).toBe('pass');
    expect(res.overall).toBe('verified');
  });

  it('wrong hash on the event at that seq_no: fail', async () => {
    const trail = trailFor(r).map(e => e.seq_no === r.audit_seq_no ? { ...e, event_hash: 'f'.repeat(64) } : e);
    const { res, check } = await auditCheck(trail);
    expect(check.status).toBe('fail');
    expect(check.detail).toMatch(/different event hash/);
    expect(res.overall).toBe('failed');
  });

  it('wrong seq_no (the trail has no event #n, even if the hash is elsewhere in it): fail', async () => {
    const trail = trailFor(r).map(e => e.seq_no === r.audit_seq_no ? { ...e, seq_no: r.audit_seq_no + 1 } : e);
    const { res, check } = await auditCheck(trail);
    expect(check.status).toBe('fail');
    expect(check.detail).toMatch(new RegExp(`no event #${r.audit_seq_no}`));
    expect(res.overall).toBe('failed');
  });

  it('wrong event type at that seq_no (same hash): fail', async () => {
    for (const type of ['rejected', 'executed', 'quorum_vote', 'escalated']) {
      const trail = trailFor(r).map(e => e.seq_no === r.audit_seq_no ? { ...e, event_type: type } : e);
      const { res, check } = await auditCheck(trail);
      expect(check.status).toBe('fail');
      expect(check.detail).toContain(`“${type}”, not “approved”`);
      expect(res.overall).toBe('failed');
    }
  });

  it('a rejected receipt needs a "rejected" event', async () => {
    const rej = vector('rejected');
    const res = await verifyReceipt(stored(rej), KEYS, runFor(rej.receipt), subtle);
    expect(res.checks.find(c => c.id === 'audit_event')!.status).toBe('pass');
    const wrong = trailFor(rej.receipt).map(e => e.seq_no === rej.receipt.audit_seq_no ? { ...e, event_type: 'approved' } : e);
    expect((await verifyReceipt(stored(rej), KEYS, runFor(rej.receipt, { audit_events: wrong }), subtle)).overall).toBe('failed');
  });

  it.each([['null', null], ['absent', undefined]] as const)('trail not loaded (%s): not checked, never a pass, so not verified', async (_n, t) => {
    const { res, check } = await auditCheck(t);
    expect(check.status).toBe('not_checked');
    expect(res.overall).toBe('cant_verify');
  });

  it('an empty loaded trail is a fail, not "not checked"', async () => {
    const { check } = await auditCheck([]);
    expect(check.status).toBe('fail');
  });

  it('event found but the trail carries no event hash (older gateway): not checked, never a pass', async () => {
    const trail = trailFor(r).map(e => ({ seq_no: e.seq_no, event_type: e.event_type }));
    const { res, check } = await auditCheck(trail);
    expect(check.status).toBe('not_checked');
    expect(res.overall).toBe('cant_verify');
  });
});

describe('isStoredReceipt', () => {
  it('accepts a gateway receipt, rejects other shapes', () => {
    expect(isStoredReceipt(stored(vector('quorum')))).toBe(true);
    for (const bad of [null, 1, 'x', {}, { receipt: {}, signature: 's' }, { receipt: [], signature: 's' },
      { receipt: vector('approved').receipt }, { receipt: { ...vector('approved').receipt, decision: 'maybe' }, signature: 's' }]) {
      expect(isStoredReceipt(bad)).toBe(false);
    }
  });
});

describe('receiptOrigin: signed at decision time, or later by receipt repair', () => {
  it('a normal receipt: not repaired, nothing unverified', () => {
    expect(receiptOrigin(vector('approved').receipt)).toEqual({ repairedAt: null, unverified: [] });
  });
  it('repaired: the signed repaired_at', () => {
    expect(receiptOrigin(vector('repaired').receipt)).toEqual({ repairedAt: '2026-12-26T12:30:00.000Z', unverified: [] });
  });
  it('backfilled: repaired_at and the unverified fields', () => {
    expect(receiptOrigin(vector('repaired_backfill').receipt))
      .toEqual({ repairedAt: '2026-12-26T12:30:00.000Z', unverified: ['quorum_threshold', 'ttl_expires_at'] });
  });
  it('ignores values of the wrong type instead of throwing', () => {
    const r = { ...vector('approved').receipt, repaired_at: 5, unverified: ['ttl_expires_at', 7] } as unknown as ApprovalReceipt;
    expect(receiptOrigin(r)).toEqual({ repairedAt: null, unverified: ['ttl_expires_at'] });
  });
  it('repaired and backfilled vectors verify like any other receipt', async () => {
    for (const name of ['repaired', 'repaired_backfill']) {
      const v = vector(name);
      const r = await verifyReceipt(stored(v), KEYS, runFor(v.receipt), subtle);
      expect(r.overall).toBe('verified');
    }
  });
});
