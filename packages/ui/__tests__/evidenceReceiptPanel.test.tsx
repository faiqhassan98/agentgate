import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { webcrypto } from 'node:crypto';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({
  usePathname: () => '/history',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { HistoryDetailPanel } from '@/components/history/HistoryDetailPanel';
import type { HistoryRun } from '@/lib/historyRuns';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Round 2: evidence bundle download (feature 4) and "Verify receipt" (feature 5) in the History panel.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

interface Vector {
  name: string; valid: boolean; signature: string;
  receipt: { correlation_id: string; binding_hash: string; approver_id: string; decision: string; audit_seq_no: number; audit_event_hash: string };
}
const VECTORS = JSON.parse(readFileSync(join(__dirname, '..', '..', 'gateway', 'test', 'fixtures', 'receipt-vectors.json'), 'utf8')) as {
  key: { key_id: string; public_key_pem: string }; vectors: Vector[];
};
const V = (name: string) => VECTORS.vectors.find(v => v.name === name)!;
const KEYS = { keys: [{ id: VECTORS.key.key_id, public_key_pem: VECTORS.key.public_key_pem, active: true }] };
const APPROVED = V('approved');

function hrun(over: Partial<HistoryRun> = {}): HistoryRun {
  return {
    id: '00000000-0000-4000-8000-000000000001', correlation_id: APPROVED.receipt.correlation_id, tool_name: 'create_pull_request',
    actor_id: 'release-bot', current_state: 'executed', risk_tier: 2, ttl_expires_at: null,
    created_at: '2026-12-26T11:59:00.000Z', updated_at: '2026-12-26T12:00:05.000Z', approved_by: 'approver-001',
    target: 'acme/widgets', decided_by: 'approver-001', decided_at: '2026-12-26T12:00:00.000Z',
    payload_hash: APPROVED.receipt.binding_hash, ...over,
  };
}

const ev = (seq: number, event_type: string, over: Record<string, unknown> = {}) => ({
  seq_no: seq, event_type, actor_id: 'release-bot', tool_name: 'create_pull_request', payload_redacted: null,
  metadata: {}, created_at: `2026-12-26T12:00:0${Math.min(seq, 9)}.000Z`, ...over,
});
// The receipt vectors point at audit event #214 with this hash: the run's "approved" event.
const DECISION_HASH = APPROVED.receipt.audit_event_hash;
const TRAIL = [
  ev(212, 'proposed', { event_hash: 'a'.repeat(64) }),
  ev(213, 'escalated', { event_hash: 'b'.repeat(64), metadata: { from: 'proposed', to: 'pending_approval', reason: 'ESCALATED_WRITE_ACTION' } }),
  ev(214, 'approved', { event_hash: DECISION_HASH, actor_id: 'approver-001', metadata: { from: 'pending_approval', to: 'approved' } }),
  ev(215, 'executed', { event_hash: 'd'.repeat(64), actor_id: 'executor', metadata: { from: 'executing', to: 'executed' } }),
];

let audit: unknown[] | null; // null = the audit request fails
let auditAfterExport: unknown[][];
let evidenceRes: () => Response;
let receiptRes: () => Response;
let keysRes: () => Response;

const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(String(input), 'http://localhost');
  const method = (init?.method ?? 'GET').toUpperCase();
  if (url.pathname === '/api/audit') return audit === null ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : json(200, { events: audit, next_cursor: null });
  if (url.pathname.endsWith('/evidence') && method === 'POST') {
    const r = evidenceRes();
    if (r.ok) audit = auditAfterExport.shift() ?? audit;
    return r;
  }
  if (url.pathname.endsWith('/receipt')) return receiptRes();
  if (url.pathname === '/api/receipt-keys') return keysRes();
  throw new Error(`unexpected ${method} ${url.toString()}`);
});
const callsTo = (suffix: string) => fetchMock.mock.calls.filter(([u]) => new URL(String(u), 'http://localhost').pathname.endsWith(suffix));

let downloads: { name: string; blob: Blob }[];
const blobs = new Map<string, Blob>();

beforeEach(() => {
  audit = TRAIL;
  auditAfterExport = [];
  const bundle = { v: 1, bundle_kind: 'single_run', exported_at: '2026-12-26T12:01:00.000Z', key_id: 'k1', runs: [], embedded_keys: [], signature: 'c2ln' };
  evidenceRes = () => json(200, bundle);
  receiptRes = () => json(200, { receipt: APPROVED.receipt, signature: APPROVED.signature });
  keysRes = () => json(200, KEYS);
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
  vi.stubGlobal('crypto', webcrypto);
  downloads = [];
  let n = 0;
  vi.stubGlobal('URL', Object.assign(URL, {
    createObjectURL: (b: Blob) => { const u = `blob:test/${++n}`; blobs.set(u, b); return u; },
    revokeObjectURL: () => {},
  }));
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    downloads.push({ name: this.download, blob: blobs.get(this.href)! });
  });
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

function renderPanel(run: HistoryRun) {
  render(
    <SWRConfig value={SWR_TEST_CONFIG}>
      <h1 id={PAGE_HEADING_ID} tabIndex={-1}>History</h1>
      <HistoryDetailPanel run={run} isOpen onClose={() => {}} />
    </SWRConfig>,
  );
  return screen.getByRole('dialog', { name: run.tool_name });
}
const section = (dialog: HTMLElement, name: string) => dialog.querySelector(`[data-section="${name}"]`) as HTMLElement | null;
const stepTitles = (dialog: HTMLElement) => [...dialog.querySelectorAll('[data-step-title]')].map(e => e.textContent);

// ---------------------------------------------------------------------------
// Feature 4: evidence bundle
// ---------------------------------------------------------------------------

describe('evidence bundle', () => {
  it('nothing is requested until the click; one click = exactly one POST and one download', async () => {
    const user = userEvent.setup();
    const dialog = renderPanel(hrun());
    await waitFor(() => expect(stepTitles(dialog).length).toBeGreaterThan(0));
    expect(callsTo('/evidence')).toHaveLength(0);
    await user.click(within(section(dialog, 'evidence')!).getByRole('button', { name: 'Download evidence bundle' }));
    await waitFor(() => expect(downloads).toHaveLength(1));
    expect(callsTo('/evidence')).toHaveLength(1);
    expect(callsTo('/evidence')[0]![1]).toMatchObject({ method: 'POST', cache: 'no-store' });
    expect(downloads[0]!.name).toBe(`pactra-evidence-${APPROVED.receipt.correlation_id}.json`);
    const status = section(dialog, 'evidence')!.querySelector('[data-evidence-status]')!;
    expect(status).toHaveTextContent('Signed');
    expect(status).toHaveTextContent('k1');
  });

  it('saves the bytes exactly as the proxy returned them', async () => {
    const raw = '{"v":1, "runs":[{"x":"ü 𝄞"}],"signature":"c2ln","key_id":"k1"}\n';
    evidenceRes = () => new Response(new TextEncoder().encode(raw), { status: 200 });
    const user = userEvent.setup();
    const dialog = renderPanel(hrun());
    await user.click(within(section(dialog, 'evidence')!).getByRole('button', { name: 'Download evidence bundle' }));
    await waitFor(() => expect(downloads).toHaveLength(1));
    expect(new Uint8Array(await downloads[0]!.blob.arrayBuffer())).toEqual(new TextEncoder().encode(raw));
  });

  it('an unsigned bundle is named and labelled as unsigned', async () => {
    evidenceRes = () => json(200, { v: 1, key_id: null, runs: [], embedded_keys: [], signature: null });
    const user = userEvent.setup();
    const dialog = renderPanel(hrun());
    await user.click(within(section(dialog, 'evidence')!).getByRole('button', { name: 'Download evidence bundle' }));
    await waitFor(() => expect(downloads).toHaveLength(1));
    expect(downloads[0]!.name).toBe(`pactra-evidence-${APPROVED.receipt.correlation_id}-unsigned.json`);
    const status = section(dialog, 'evidence')!.querySelector('[data-evidence-status]')!;
    expect(status.querySelector('[data-evidence-unsigned]')).toHaveTextContent(/Unsigned.*no signature/);
    // verify-evidence refuses unsigned bundles (BUNDLE_UNSIGNED) unless told otherwise.
    expect(status.querySelector('[data-evidence-unsigned]')).toHaveTextContent(/verify-evidence command rejects it unless you pass --allow-unsigned/);
    expect(status).not.toHaveTextContent(/\bSigned\b/);
  });

  it('after an export the trail reloads until the evidence_exported event shows, with its label', async () => {
    const exported = ev(216, 'evidence_exported', { actor_id: 'approver-001', metadata: { bundle_kind: 'single_run', run_count: 1 } });
    // The event is written just after the answer: the first reload doesn't have it yet.
    auditAfterExport = [TRAIL];
    const user = userEvent.setup();
    const dialog = renderPanel(hrun());
    await waitFor(() => expect(stepTitles(dialog)).toContain('Executed'));
    await user.click(within(section(dialog, 'evidence')!).getByRole('button', { name: 'Download evidence bundle' }));
    await waitFor(() => expect(downloads).toHaveLength(1));
    audit = [...TRAIL, exported];
    await waitFor(() => expect(stepTitles(dialog)).toContain('Evidence exported by approver-001'), { timeout: 4000 });
  });

  it.each(['approved', 'executing', 'pending_approval'])('a run that is %s is not offered (the gateway answers 409)', async (state) => {
    const dialog = renderPanel(hrun({ current_state: state }));
    const sec = section(dialog, 'evidence')!;
    expect(within(sec).queryByRole('button')).toBeNull();
    expect(sec.querySelector('[data-evidence-unavailable]')).toHaveTextContent('once a run has finished');
    expect(callsTo('/evidence')).toHaveLength(0);
  });

  it.each(['executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown'])('a %s run is offered', (state) => {
    const dialog = renderPanel(hrun({ current_state: state }));
    expect(within(section(dialog, 'evidence')!).getByRole('button', { name: 'Download evidence bundle' })).toBeInTheDocument();
  });

  it.each([
    [409, 'RUN_NOT_TERMINAL', 'hasn’t finished yet'],
    [503, 'EVIDENCE_SERVICE_UNAVAILABLE', 'isn’t available'],
    [502, 'GATEWAY_UNREACHABLE', 'Can’t reach the gateway. Nothing was exported.'],
    [502, 'GATEWAY_TIMEOUT', 'shows in the audit log'],
    [502, 'GATEWAY_BAD_RESPONSE', 'wasn’t a valid evidence bundle'],
  ])('%s %s: says so, downloads nothing, and the button works again', async (status, code, text) => {
    evidenceRes = () => json(status, { error: code });
    const user = userEvent.setup();
    const dialog = renderPanel(hrun());
    const button = within(section(dialog, 'evidence')!).getByRole('button', { name: 'Download evidence bundle' });
    await user.click(button);
    await waitFor(() => expect(section(dialog, 'evidence')!.querySelector('[data-evidence-error]')).toHaveTextContent(text));
    expect(downloads).toHaveLength(0);
    expect(button).toBeEnabled();
  });
});

// ---------------------------------------------------------------------------
// Feature 5: verify receipt
// ---------------------------------------------------------------------------

describe('verify receipt', () => {
  async function verify(run: HistoryRun = hrun()) {
    const user = userEvent.setup();
    const dialog = renderPanel(run);
    await waitFor(() => expect(stepTitles(dialog).length).toBeGreaterThan(0));
    const sec = section(dialog, 'receipt')!;
    await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
    return { user, dialog, sec };
  }
  const result = (sec: HTMLElement) => sec.querySelector('[data-receipt-result]') as HTMLElement | null;
  const checkStatus = (sec: HTMLElement) => Object.fromEntries([...sec.querySelectorAll('[data-receipt-check]')].map(li => [li.getAttribute('data-receipt-check'), li.getAttribute('data-status')]));

  it('nothing is fetched until the click', async () => {
    const dialog = renderPanel(hrun());
    await waitFor(() => expect(stepTitles(dialog).length).toBeGreaterThan(0));
    expect(callsTo('/receipt')).toHaveLength(0);
    expect(callsTo('/receipt-keys')).toHaveLength(0);
  });

  it('a gateway-signed receipt for this run: verified, all six checks pass, and the limits are spelled out', async () => {
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
    expect(result(sec)).toHaveTextContent('Receipt verified');
    expect(checkStatus(sec)).toEqual({ signature: 'pass', run_id: 'pass', binding_hash: 'pass', decision: 'pass', audit_event: 'pass', approver: 'pass' });
    const scope = sec.querySelector('[data-receipt-scope]');
    expect(scope).toHaveTextContent(/^This shows/);
    expect(scope).toHaveTextContent('the audit event in this run’s trail that recorded the decision');
    expect(scope).toHaveTextContent(/doesn’t show the gateway is honest: the key, the receipt and the audit trail all come from this gateway/);
    await waitFor(() => expect(sec.querySelector('[data-receipt-key-fingerprint]')).toHaveTextContent(/^SHA-256 [0-9a-f]{4}/));
    expect(within(sec).getByRole('link', { name: 'System health' })).toHaveAttribute('href', '/system');
  });

  it('a normal receipt says it was signed at decision time, and lists nothing as unverified', async () => {
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
    expect(sec.querySelector('[data-receipt-origin]')).toHaveAttribute('data-receipt-origin', 'decision');
    expect(sec.querySelector('[data-receipt-unverified]')).toBeNull();
  });

  it('a receipt signed later by receipt repair: still verified, and says so (repaired_at is signed content)', async () => {
    const r = V('repaired');
    receiptRes = () => json(200, { receipt: r.receipt, signature: r.signature });
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
    const o = sec.querySelector('[data-receipt-origin]');
    expect(o).toHaveAttribute('data-receipt-origin', 'repaired');
    expect(o).toHaveTextContent(/^Later, by receipt repair, at /);
    expect(o?.querySelector('time')).toHaveAttribute('dateTime', '2026-12-26T12:30:00.000Z');
    expect(sec.querySelector('[data-receipt-unverified]')).toBeNull();
  });

  it('a backfilled receipt: verified, repaired, and names the fields it could not prove', async () => {
    const r = V('repaired_backfill');
    receiptRes = () => json(200, { receipt: r.receipt, signature: r.signature });
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
    expect(sec.querySelector('[data-receipt-origin]')).toHaveAttribute('data-receipt-origin', 'repaired');
    const u = sec.querySelector('[data-receipt-unverified]');
    expect(u).toHaveTextContent('quorum threshold, time limit (TTL)');
  });

  it('the repair mark or the unverified list removed: the signature fails', async () => {
    for (const name of ['tampered_repair_mark_removed', 'tampered_unverified_removed']) {
      const t = V(name);
      receiptRes = () => json(200, { receipt: t.receipt, signature: t.signature });
      const { sec } = await verify();
      await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'failed'));
      expect(checkStatus(sec)['signature']).toBe('fail');
      cleanup();
    }
  });

  it('M2: signed with a key the gateway doesn’t publish: says it can’t be checked, never that the gateway publishes it', async () => {
    keysRes = () => json(200, { keys: [{ id: 'some-other-key', public_key_pem: VECTORS.key.public_key_pem, active: true }] });
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).not.toBeNull());
    expect(checkStatus(sec)['signature']).toBe('unavailable');
    const scope = sec.querySelector('[data-receipt-scope]');
    expect(scope).toHaveAttribute('data-receipt-scope', 'no-key');
    expect(scope).toHaveTextContent(/^The gateway doesn’t publish a key with this ID, so this receipt can’t be checked here\.$/);
    expect(sec).not.toHaveTextContent(/publishes as|used to|retired|no longer/);
  });

  it('a tampered receipt: verification failed on the signature', async () => {
    const t = V('tampered_binding_hash');
    receiptRes = () => json(200, { receipt: t.receipt, signature: t.signature });
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'failed'));
    expect(result(sec)).toHaveTextContent('Verification failed');
    expect(checkStatus(sec)['signature']).toBe('fail');
  });

  it('a genuine receipt for another run fails the run ID check', async () => {
    const other = V('rejected');
    receiptRes = () => json(200, { receipt: other.receipt, signature: other.signature });
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'failed'));
    expect(checkStatus(sec)).toMatchObject({ signature: 'pass', run_id: 'fail' });
  });

  it('no Ed25519 in this browser: "Can’t verify here", never verified or failed', async () => {
    vi.stubGlobal('crypto', {
      getRandomValues: webcrypto.getRandomValues.bind(webcrypto),
      subtle: {
        importKey: async () => { throw new DOMException('Unrecognized algorithm name', 'NotSupportedError'); },
        digest: webcrypto.subtle.digest.bind(webcrypto.subtle),
      },
    });
    const { sec } = await verify();
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'cant_verify'));
    expect(result(sec)).toHaveTextContent('Can’t verify here');
    expect(checkStatus(sec)['signature']).toBe('unavailable');
    expect(result(sec)).not.toHaveTextContent(/Receipt verified|Verification failed/);
    expect(sec.querySelector('[data-receipt-scope]')).toHaveTextContent(/^A pass would show/);
  });

  it('no receipt stored: neutral, no promise it will appear, never "verified" or "tampered"; Retry checks again', async () => {
    receiptRes = () => json(404, { error: 'NOT_FOUND' });
    const { user, sec } = await verify();
    const none = await waitFor(() => { const el = sec.querySelector('[data-receipt-none]'); expect(el).not.toBeNull(); return el as HTMLElement; });
    expect(none).toHaveTextContent('No receipt is stored for this run.');
    expect(none).toHaveTextContent('Runs decided before receipt signing was set up never get one');
    expect(none).toHaveTextContent('a decision from the last few seconds may still be writing it');
    expect(none.textContent).not.toMatch(/verified|tamper|will appear|will be|soon|invalid|failed/i);
    expect(result(sec)).toBeNull();

    receiptRes = () => json(200, { receipt: APPROVED.receipt, signature: APPROVED.signature });
    await user.click(within(none).getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
    expect(callsTo('/receipt')).toHaveLength(2);
  });

  it('no receipt, and the trail says writing it failed: says that too', async () => {
    audit = [...TRAIL, ev(216, 'receipt_write_failed', { actor_id: 'approver-001' })];
    receiptRes = () => json(404, { error: 'NOT_FOUND' });
    const user = userEvent.setup();
    const dialog = renderPanel(hrun());
    await waitFor(() => expect(stepTitles(dialog)).toContain('Receipt couldn’t be written'));
    const sec = section(dialog, 'receipt')!;
    await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
    await waitFor(() => expect(sec.querySelector('[data-receipt-none]')).toHaveTextContent('writing this run’s receipt failed'));
  });

  it('no receipt and no signing key configured: says signing isn’t configured', async () => {
    receiptRes = () => json(404, { error: 'NOT_FOUND' });
    keysRes = () => json(200, { keys: [] });
    const { sec } = await verify();
    await waitFor(() => expect(sec.querySelector('[data-receipt-none]')).toHaveTextContent('no receipt signing key configured'));
  });

  it('gateway unreachable: an error, not a verdict', async () => {
    receiptRes = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    keysRes = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    const { sec } = await verify();
    await waitFor(() => expect(sec.querySelector('[data-receipt-error]')).toHaveTextContent('Can’t reach the gateway'));
    expect(result(sec)).toBeNull();
    expect(within(sec).getByRole('button', { name: 'Verify receipt' })).toBeEnabled();
  });

  it('a body that isn’t a receipt: an error, nothing checked', async () => {
    receiptRes = () => json(200, { hello: 'world' });
    const { sec } = await verify();
    await waitFor(() => expect(sec.querySelector('[data-receipt-error]')).toHaveTextContent('wasn’t a receipt'));
    expect(result(sec)).toBeNull();
  });

  it('not offered for a PAYLOAD_HASH_MISMATCH rejection (that path never writes a receipt)', () => {
    const dialog = renderPanel(hrun({ current_state: 'rejected', decided_by: null, approved_by: null }));
    expect(section(dialog, 'receipt')).toBeNull();
  });

  it.each(['expired', 'blocked'])('not offered for a %s run (no human decision)', (state) => {
    const dialog = renderPanel(hrun({ current_state: state, decided_by: null, decided_at: null, approved_by: null }));
    expect(section(dialog, 'receipt')).toBeNull();
  });

  it('not offered for a run the policy allowed without a decision', () => {
    const dialog = renderPanel(hrun({ decided_by: null, decided_at: null, approved_by: null }));
    expect(section(dialog, 'receipt')).toBeNull();
  });

  it('offered for a rejection by an approver, and the rejected receipt verifies', async () => {
    const r = V('rejected');
    receiptRes = () => json(200, { receipt: r.receipt, signature: r.signature });
    audit = [
      ev(213, 'escalated', { event_hash: 'b'.repeat(64), metadata: { from: 'proposed', to: 'pending_approval' } }),
      ev(214, 'rejected', { event_hash: r.receipt.audit_event_hash, actor_id: r.receipt.approver_id, metadata: { from: 'pending_approval', to: 'rejected' } }),
    ];
    const { sec } = await verify(hrun({
      correlation_id: r.receipt.correlation_id, current_state: 'rejected', approved_by: null,
      decided_by: r.receipt.approver_id, payload_hash: r.receipt.binding_hash,
    }));
    await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
  });

  describe('audit event check against the loaded trail', () => {
    it('the trail’s decision event has the receipt’s seq_no, type and hash: pass', async () => {
      const { sec } = await verify();
      await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'verified'));
      const li = sec.querySelector('[data-receipt-check="audit_event"]');
      expect(li).toHaveAttribute('data-status', 'pass');
      expect(li).toHaveTextContent('#214');
    });

    it('the event at that seq_no has a different hash: fail', async () => {
      audit = TRAIL.map(e => e.seq_no === 214 ? { ...e, event_hash: 'f'.repeat(64) } : e);
      const { sec } = await verify();
      await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'failed'));
      expect(checkStatus(sec)).toMatchObject({ signature: 'pass', audit_event: 'fail' });
      expect(sec.querySelector('[data-receipt-check="audit_event"]')).toHaveTextContent('different event hash');
    });

    it('trail not loaded (audit request failed): not checked, so not verified', async () => {
      audit = null;
      const user = userEvent.setup();
      const dialog = renderPanel(hrun());
      await waitFor(() => expect(callsTo('/api/audit').length).toBeGreaterThan(0));
      const sec = section(dialog, 'receipt')!;
      await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
      await waitFor(() => expect(result(sec)).toHaveAttribute('data-receipt-result', 'cant_verify'));
      expect(checkStatus(sec)).toMatchObject({ signature: 'pass', audit_event: 'not_checked' });
      expect(result(sec)).not.toHaveTextContent('Receipt verified');
    });
  });
});

// ---------------------------------------------------------------------------
// R6: the open panel follows the run's outcome
// ---------------------------------------------------------------------------

describe('when the run changes while the panel is open', () => {
  function renderLive(run: HistoryRun) {
    const ui = (r: HistoryRun) => (
      <SWRConfig value={SWR_TEST_CONFIG}>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>History</h1>
        <HistoryDetailPanel run={r} isOpen onClose={() => {}} />
      </SWRConfig>
    );
    const { rerender } = render(ui(run));
    return { dialog: screen.getByRole('dialog', { name: run.tool_name }), update: (r: HistoryRun) => rerender(ui(r)) };
  }

  it('announces the new outcome in a live region that was there from the start', async () => {
    const { dialog, update } = renderLive(hrun({ current_state: 'approved' }));
    const live = dialog.querySelector('[data-history-live]')!;
    expect(live).toHaveAttribute('role', 'status');
    expect(live).toBeEmptyDOMElement();
    update(hrun({ current_state: 'executed' }));
    await waitFor(() => expect(live.querySelector('[data-outcome-changed]')).toHaveTextContent(/^Outcome changed to .+ while this panel was open\.$/));
    expect(screen.getByRole('dialog', { name: 'create_pull_request' })).toBe(dialog);
  });

  it('a receipt result checked before the change says so, until checked again', async () => {
    const user = userEvent.setup();
    const { dialog, update } = renderLive(hrun({ current_state: 'approved' }));
    await waitFor(() => expect(stepTitles(dialog).length).toBeGreaterThan(0));
    const sec = section(dialog, 'receipt')!;
    await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
    await waitFor(() => expect(sec.querySelector('[data-receipt-result]')).toHaveAttribute('data-receipt-result', 'verified'));
    expect(sec.querySelector('[data-receipt-before-change]')).toBeNull();

    update(hrun({ current_state: 'executed' }));
    await waitFor(() => expect(sec.querySelector('[data-receipt-before-change]'))
      .toHaveTextContent('Checked before the run’s outcome changed: check again to verify against the current record.'));

    await user.click(within(sec).getByRole('button', { name: /Verify receipt|Check again/ }));
    await waitFor(() => expect(sec.querySelector('[data-receipt-before-change]')).toBeNull());
  });
});
