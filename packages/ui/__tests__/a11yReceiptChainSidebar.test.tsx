import { act, render, screen, waitFor, within } from '@testing-library/react';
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
import { ChainStatusBanner } from '@/components/audit/ChainStatusBanner';
import { Sidebar } from '@/components/layout/Sidebar';
import { ToastProvider } from '@/components/ui/Toast';
import type { HistoryRun } from '@/lib/historyRuns';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Accessibility round: A2 (evidence), A5 and A9 (chain banner), A8 and
// addition 1 (receipt re-checks), A4 (Queue link label in name).

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const VECTORS = JSON.parse(readFileSync(join(__dirname, '..', '..', 'gateway', 'test', 'fixtures', 'receipt-vectors.json'), 'utf8')) as {
  key: { key_id: string; public_key_pem: string };
  vectors: { name: string; signature: string; receipt: { correlation_id: string; binding_hash: string; audit_event_hash: string } }[];
};
const APPROVED = VECTORS.vectors.find(v => v.name === 'approved')!;
const KEYS = { keys: [{ id: VECTORS.key.key_id, public_key_pem: VECTORS.key.public_key_pem, active: true }] };

const hrun = (): HistoryRun => ({
  id: '00000000-0000-4000-8000-000000000001', correlation_id: APPROVED.receipt.correlation_id, tool_name: 'create_pull_request',
  actor_id: 'release-bot', current_state: 'executed', risk_tier: 2, ttl_expires_at: null,
  created_at: '2026-12-26T11:59:00.000Z', updated_at: '2026-12-26T12:00:05.000Z', approved_by: 'approver-001',
  target: 'acme/widgets', decided_by: 'approver-001', decided_at: '2026-12-26T12:00:00.000Z', payload_hash: APPROVED.receipt.binding_hash,
});
const ev = (seq: number, event_type: string, over: Record<string, unknown> = {}) => ({
  seq_no: seq, event_type, actor_id: 'release-bot', tool_name: 'create_pull_request', payload_redacted: null,
  metadata: {}, created_at: `2026-12-26T12:00:0${Math.min(seq, 9)}.000Z`, ...over,
});
const TRAIL = [
  ev(212, 'proposed', { event_hash: 'a'.repeat(64) }),
  ev(214, 'approved', { event_hash: APPROVED.receipt.audit_event_hash, actor_id: 'approver-001', metadata: { from: 'pending_approval', to: 'approved' } }),
];

let receiptRes: () => Response | Promise<Response>;
let evidenceRes: () => Response | Promise<Response>;
let chainRes: () => Response | Promise<Response>;
let runsRes: () => Response;
const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/audit') return json(200, { events: TRAIL, next_cursor: null });
  if (url.pathname === '/api/audit/chain-status') return chainRes();
  if (url.pathname.endsWith('/receipt')) return receiptRes();
  if (url.pathname === '/api/receipt-keys') return json(200, KEYS);
  if (url.pathname.endsWith('/evidence') && init?.method === 'POST') return evidenceRes();
  if (url.pathname === '/api/runs') return runsRes();
  throw new Error(`unexpected ${url.toString()}`);
});
const callsTo = (suffix: string) => fetchMock.mock.calls.filter(([u]) => new URL(String(u), 'http://localhost').pathname.endsWith(suffix));

function gate<T>(value: () => T) {
  let open!: () => void;
  const p = new Promise<void>(r => { open = r; });
  return { wait: () => p.then(value), open: () => act(async () => { open(); await p; }) };
}

beforeEach(() => {
  receiptRes = () => json(200, { receipt: APPROVED.receipt, signature: APPROVED.signature });
  evidenceRes = () => json(200, { v: 1, bundle_kind: 'single_run', key_id: 'k1', runs: [], embedded_keys: [], signature: 'c2ln' });
  chainRes = () => json(200, CHAIN_OK);
  runsRes = () => json(200, { runs: [], next_cursor: null });
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
  vi.stubGlobal('crypto', webcrypto);
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:test/1', revokeObjectURL: () => {} }));
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  window.localStorage.clear();
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

function renderPanel() {
  render(
    <SWRConfig value={SWR_TEST_CONFIG}>
      <h1 id={PAGE_HEADING_ID} tabIndex={-1}>History</h1>
      <HistoryDetailPanel run={hrun()} isOpen onClose={() => {}} />
    </SWRConfig>,
  );
  const dialog = screen.getByRole('dialog', { name: 'create_pull_request' });
  return { dialog, sec: dialog.querySelector<HTMLElement>('[data-section="receipt"]')! };
}

describe('Verify receipt', () => {
  it('first check: the button keeps focus while checking, then focus moves to the result’s Check again; one line is announced', async () => {
    const g = gate(() => json(200, { receipt: APPROVED.receipt, signature: APPROVED.signature }));
    receiptRes = () => g.wait();
    const { sec } = renderPanel();
    const announce = sec.querySelector('[data-receipt-announce]')!;
    expect(announce).toHaveAttribute('role', 'status');
    const verify = within(sec).getByRole('button', { name: 'Verify receipt' });
    verify.focus();
    const user = userEvent.setup();
    await user.keyboard('{Enter}');
    expect(await within(sec).findByRole('button', { name: 'Checking…' })).toBe(verify);
    expect(verify).toHaveFocus();
    expect(verify).toHaveAttribute('aria-disabled', 'true');
    await user.keyboard('{Enter}{Enter}');
    await user.dblClick(verify);
    expect(callsTo('/receipt')).toHaveLength(1);
    await g.open();
    const again = await within(sec).findByRole('button', { name: 'Check again' });
    await waitFor(() => expect(again).toHaveFocus());
    expect(sec.querySelector('[data-receipt-announce]')).toBe(announce);
    expect(announce).toHaveTextContent(/^Receipt verified: \d+ of \d+ checks passed\. Checked at .+\.$/);
    // The full breakdown is not in a live region any more (A8).
    expect(sec.querySelector('[data-receipt-status]')).not.toHaveAttribute('role');
    expect(sec.querySelector('[data-receipt-status]')).not.toHaveAttribute('aria-live');
  });

  it('Check again: same button, focused, "Checking…"; the old result stays, marked as from the earlier check; then the new time shows', async () => {
    const { sec } = renderPanel();
    const user = userEvent.setup();
    await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
    const again = await within(sec).findByRole('button', { name: 'Check again' });
    await waitFor(() => expect(sec.querySelector('[data-receipt-checked-at]')).toHaveTextContent(/^Last checked at .+\.$/));
    const firstTime = sec.querySelector('[data-receipt-checked-at] time')!.getAttribute('datetime');

    const g = gate(() => json(200, { receipt: APPROVED.receipt, signature: APPROVED.signature }));
    receiptRes = () => g.wait();
    again.focus();
    await new Promise(r => setTimeout(r, 5)); // so the next check's time differs
    await user.keyboard('{Enter}');
    expect(await within(sec).findByRole('button', { name: 'Checking…' })).toBe(again);
    expect(again).toHaveFocus();
    await user.keyboard('{Enter}{Enter}');
    expect(callsTo('/receipt')).toHaveLength(2);
    expect(sec.querySelector('[data-receipt-result]')).toHaveAttribute('data-receipt-result', 'verified');
    expect(sec.querySelector('[data-receipt-status]')).toHaveAttribute('data-stale');
    expect(sec.querySelector('[data-receipt-status]')).toHaveAttribute('aria-busy', 'true');
    expect(sec.querySelector('[data-receipt-checked-at]')).toHaveTextContent(/^Checking again… The result below is from the check at .+\.$/);

    await g.open();
    await waitFor(() => expect(within(sec).getByRole('button', { name: 'Check again' })).toBe(again));
    expect(again).toHaveFocus();
    expect(sec.querySelector('[data-receipt-status]')).not.toHaveAttribute('data-stale');
    expect(sec.querySelector('[data-receipt-checked-at]')).toHaveTextContent(/^Last checked at /);
    expect(sec.querySelector('[data-receipt-checked-at] time')!.getAttribute('datetime')).not.toBe(firstTime);
  });

  it('a failed re-check replaces the "verified" result; focus moves to the button that is now shown', async () => {
    const { sec } = renderPanel();
    const user = userEvent.setup();
    await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
    const again = await within(sec).findByRole('button', { name: 'Check again' });
    receiptRes = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    again.focus();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(sec.querySelector('[data-receipt-error]')).toHaveTextContent('Can’t reach the gateway'));
    expect(sec.querySelector('[data-receipt-result]')).toBeNull();
    expect(sec).not.toHaveTextContent('Receipt verified');
    await waitFor(() => expect(within(sec).getByRole('button', { name: 'Verify receipt' })).toHaveFocus());
    expect(sec.querySelector('[data-receipt-announce]')).toHaveTextContent(/^Can’t reach the gateway/);
  });

  it('Retry (no receipt stored): same button, focused, "Checking…" while the old text stays', async () => {
    receiptRes = () => json(404, { error: 'NOT_FOUND' });
    const { sec } = renderPanel();
    const user = userEvent.setup();
    await user.click(within(sec).getByRole('button', { name: 'Verify receipt' }));
    const none = await waitFor(() => { const el = sec.querySelector<HTMLElement>('[data-receipt-none]'); expect(el).not.toBeNull(); return el!; });
    const retry = within(none).getByRole('button', { name: 'Retry' });
    const g = gate(() => json(404, { error: 'NOT_FOUND' }));
    receiptRes = () => g.wait();
    retry.focus();
    await user.keyboard('{Enter}');
    expect(await within(sec).findByRole('button', { name: 'Checking…' })).toBe(retry);
    expect(sec.querySelector('[data-receipt-none]')).toBe(none);
    expect(retry).toHaveFocus();
    await g.open();
    await waitFor(() => expect(within(none).getByRole('button', { name: 'Retry' })).toBe(retry));
    expect(retry).toHaveFocus();
  });
});

describe('Download evidence bundle', () => {
  it('keeps focus while preparing; double click and repeated Enter export once', async () => {
    const g = gate(() => json(200, { v: 1, bundle_kind: 'single_run', key_id: 'k1', runs: [], embedded_keys: [], signature: 'c2ln' }));
    evidenceRes = () => g.wait();
    const { dialog } = renderPanel();
    const sec = dialog.querySelector<HTMLElement>('[data-section="evidence"]')!;
    const button = within(sec).getByRole('button', { name: 'Download evidence bundle' });
    const user = userEvent.setup();
    await user.dblClick(button);
    button.focus();
    await user.keyboard('{Enter}{Enter}');
    expect(button).toHaveFocus();
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(button).not.toBeDisabled();
    expect(callsTo('/evidence')).toHaveLength(1);
    await g.open();
    await waitFor(() => expect(within(sec).getByRole('button', { name: 'Download evidence bundle' })).toBe(button));
    expect(button).toHaveFocus();
    expect(callsTo('/evidence')).toHaveLength(1);
  });

  it('two presses before React re-renders export once (handler guard)', async () => {
    const g = gate(() => json(200, { v: 1, bundle_kind: 'single_run', key_id: 'k1', runs: [], embedded_keys: [], signature: 'c2ln' }));
    evidenceRes = () => g.wait();
    const { dialog } = renderPanel();
    const button = within(dialog.querySelector<HTMLElement>('[data-section="evidence"]')!).getByRole('button', { name: 'Download evidence bundle' });
    act(() => { button.click(); button.click(); });
    expect(callsTo('/evidence')).toHaveLength(1);
    await g.open();
  });
});

// ── Chain banner ─────────────────────────────────────────────────────────────

const CHAIN_OK = {
  head_seq_no: 42, head_event_hash: 'ab'.repeat(32), head_event_type: 'approved', head_created_at: null,
  head_matches_events_table: true, checked_at: '2026-01-01T00:00:00.000Z', note: 'n',
};
const chainState = () => document.querySelector('[data-chain-state]')?.getAttribute('data-chain-state');
const live = () => document.querySelector('[data-chain-live]')!;
function renderBanner() { return render(<SWRConfig value={SWR_TEST_CONFIG}><ChainStatusBanner /></SWRConfig>); }

describe('Chain banner', () => {
  it('Check again: the button stays, focused, "Checking…" and busy; the result is marked as previous; then "Checked again at"', async () => {
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    const button = screen.getByRole('button', { name: 'Check again' });
    const g = gate(() => json(200, { ...CHAIN_OK, checked_at: '2026-01-01T00:01:00.000Z' }));
    chainRes = () => g.wait();
    button.focus();
    const user = userEvent.setup();
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('button', { name: 'Checking…' })).toBe(button);
    expect(button).toHaveFocus();
    expect(button).toHaveAttribute('aria-busy', 'true');
    expect(button).toHaveAttribute('aria-disabled', 'true');
    await user.keyboard('{Enter}{Enter}');
    expect(callsTo('/chain-status')).toHaveLength(2);
    expect(document.querySelector('[data-chain-rechecking]')).toHaveTextContent('from the previous check');
    expect(chainState()).toBe('passed');

    await g.open();
    await waitFor(() => expect(screen.getByRole('button', { name: 'Check again' })).toBe(button));
    expect(button).toHaveFocus();
    expect(document.querySelector('[data-chain-rechecking]')).toBeNull();
    expect(document.querySelector('[data-chain-checked-at]')).toHaveTextContent(/^Checked again at .+\.$/);
    // The checked-again line is inside the polite region, which is read whole.
    expect(live()).toContainElement(document.querySelector('[data-chain-checked-at]') as HTMLElement);
  });

  it('the text sits in one persistent role="status" (read whole); the button is outside it', async () => {
    renderBanner();
    const region = live();
    expect(region).toHaveAttribute('role', 'status');
    expect(region).toHaveAttribute('aria-atomic', 'true');
    await waitFor(() => expect(chainState()).toBe('passed'));
    expect(live()).toBe(region);
    expect(region).toHaveTextContent(/Head check passed at seq #42/);
    expect(region).not.toContainElement(screen.getByRole('button', { name: 'Check again' }));
  });

  it('a failure found by a background refresh mounts a new role="alert" with the text; focus on Check again is kept', async () => {
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    const statusRegion = live();
    const button = screen.getByRole('button', { name: 'Check again' });
    button.focus();
    chainRes = () => json(200, { ...CHAIN_OK, head_matches_events_table: false, failed_check: 'head_hash_matches' });
    await userEvent.setup().keyboard('{Enter}');
    await waitFor(() => expect(chainState()).toBe('failed'));
    const alert = screen.getByRole('alert');
    expect(alert).not.toBe(statusRegion); // a new element, not a role switched in place
    expect(alert).toBe(live());
    expect(alert).toHaveTextContent('Chain head check FAILED at seq #42.');
    expect(alert).toHaveTextContent(/verify-chain/);
    expect(button).toHaveFocus();
    expect(document.querySelector('[data-chain-live][role="status"]')).toBeNull();
  });

  it('Retry while unavailable: the button stays mounted and focused through the check', async () => {
    chainRes = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('unavailable'));
    const retry = screen.getByRole('button', { name: 'Retry' });
    const g = gate(() => json(200, CHAIN_OK));
    chainRes = () => g.wait();
    retry.focus();
    await userEvent.setup().keyboard('{Enter}');
    expect(await screen.findByRole('button', { name: 'Checking…' })).toBe(retry);
    expect(retry).toHaveFocus();
    await g.open();
    await waitFor(() => expect(chainState()).toBe('passed'));
    expect(screen.getByRole('button', { name: 'Check again' })).toBe(retry);
    expect(retry).toHaveFocus();
  });
});

// ── Sidebar Queue link (A4, WCAG 2.5.3) ──────────────────────────────────────

function renderSidebar() {
  return render(<SWRConfig value={SWR_TEST_CONFIG}><ToastProvider><Sidebar /></ToastProvider></SWRConfig>);
}
const queueLink = () => within(screen.getByRole('complementary', { name: 'Sidebar' })).getByRole('link', { name: /^Queue/ });
const runs = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `r${i}`, correlation_id: `c${i}`, tool_name: 't', actor_id: 'a', current_state: 'pending_approval', risk_tier: 1, ttl_expires_at: null, created_at: '2026-01-01T00:00:00.000Z' }));

describe('Queue link label in name', () => {
  it('expanded: no aria-label; the name is the visible text plus a hidden " pending"', async () => {
    runsRes = () => json(200, { runs: runs(3), next_cursor: null });
    renderSidebar();
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3 pending'));
    const link = queueLink();
    expect(link).not.toHaveAttribute('aria-label');
    const count = link.querySelector('[data-pending-count]')!;
    expect(count).not.toHaveAttribute('aria-hidden');
    // The visible text (everything but the hidden parts) starts the name.
    const clone = link.cloneNode(true) as HTMLElement;
    clone.querySelectorAll('.sr-only, [aria-hidden="true"]').forEach(e => e.remove());
    expect(clone.textContent!.replace(/\s+/g, ' ').trim()).toBe('Queue 3');
    expect(count.querySelector('.sr-only')).toHaveTextContent('pending');
  });

  it('collapsed: the only visible text is the badge, so the link keeps its spelled-out label (which contains it)', async () => {
    window.localStorage.setItem('pactra.sidebar.collapsed', '1');
    runsRes = () => json(200, { runs: runs(3), next_cursor: null });
    renderSidebar();
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue, 3 pending'));
    expect(queueLink().querySelector('[data-pending-count]')).toHaveTextContent('3');
  });
});
