import { render, screen, waitFor, within, act, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig } from 'swr';
import type { ReactNode } from 'react';

let mockSearch = '';
const replace = vi.fn();
vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(mockSearch),
  usePathname: () => '/audit',
  useRouter: () => ({ replace, push: vi.fn() }),
}));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { HistoryTable } from '@/components/history/HistoryTable';
import { HistoryDetailPanel } from '@/components/history/HistoryDetailPanel';
import { ChainStatusBanner, CHAIN_FRESH_MS } from '@/components/audit/ChainStatusBanner';
import { AuditTable } from '@/components/audit/AuditTable';
import { AuditFilters } from '@/components/audit/AuditFilters';
import { StableHistory, historyUrl, type HistoryRun, type HistoryResponse } from '@/lib/historyRuns';
import { stateTone } from '@/lib/runDisplay';
import { formatDateTime } from '@/lib/datetime';
import { reasonText } from '@/lib/escalation';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { pollTick } from './helpers/poll';

// Step 3: History and Audit log.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

// History's page 1 poll (5 s).
let pollHead: () => Promise<unknown> = async () => {};
function Refresher() {
  const { mutate } = useSWRConfig();
  pollHead = () => mutate(historyUrl('all'));
  return null;
}
function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <Refresher />
      <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Page</h1>
      {children}
    </SWRConfig>
  );
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const T0 = Date.UTC(2026, 0, 1);
const pad = (n: number) => String(n).padStart(3, '0');
const minute = (m: number) => new Date(T0 + m * 60_000).toISOString();

function hrun(n: number, over: Partial<HistoryRun> = {}): HistoryRun {
  return {
    id: `00000000-0000-4000-8000-000000000${pad(n)}`,
    correlation_id: `00000000-0000-4000-9000-000000000${pad(n)}`,
    tool_name: 'create_issue',
    actor_id: `agent-${pad(n)}`,
    current_state: 'executed',
    risk_tier: 1,
    ttl_expires_at: null,
    created_at: minute(n),
    updated_at: minute(n),
    approved_by: 'approver-001',
    target: 'acme/widgets',
    decided_by: 'approver-001',
    decided_at: minute(n - 0.5),
    ...over,
  };
}

// Keyset paging like the gateway: (updated_at, id) descending, state filter.
let decided: HistoryRun[];
function historyPage(url: URL): Response {
  const limit = Number(url.searchParams.get('limit'));
  const states = new Set((url.searchParams.get('state') ?? '').split(','));
  const tuple = (r: HistoryRun) => `${r.updated_at}|${r.id}`;
  const rows = decided.filter(r => states.has(r.current_state)).sort((a, b) => tuple(b).localeCompare(tuple(a)));
  const cursor = url.searchParams.get('cursor');
  const after = cursor === null ? rows : rows.filter(r => tuple(r) < cursor);
  const slice = after.slice(0, limit);
  return json(200, { runs: slice, next_cursor: after.length > limit ? tuple(slice[slice.length - 1]!) : null });
}

type Handler = (url: URL) => Response | Promise<Response>;
let handler: Handler;
const fetchMock = vi.fn(async (input: RequestInfo | URL) => handler(new URL(String(input), 'http://localhost')));
const calls = (path: string) => fetchMock.mock.calls.map(([u]) => new URL(String(u), 'http://localhost')).filter(u => u.pathname === path);

const writeText = vi.fn(async () => {});

beforeEach(() => {
  mockSearch = '';
  replace.mockClear();
  decided = Array.from({ length: 30 }, (_, i) => hrun(i + 1));
  handler = (url) => {
    if (url.pathname === '/api/runs') return historyPage(url);
    if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
    throw new Error(`unexpected ${url.toString()}`);
  };
  fetchMock.mockClear();
  writeText.mockClear();
  vi.stubGlobal('fetch', fetchMock);
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

const shown = () => [...document.querySelectorAll('[data-row-open]')].map(b => b.getAttribute('data-row-open'));
const idOf = (n: number) => hrun(n).id;
const newestFirst = (ns: number[]) => [...ns].sort((a, b) => b - a).map(idOf);

// ---------------------------------------------------------------------------
// History: list
// ---------------------------------------------------------------------------

describe('History list', () => {
  it('columns include target, decided by and the decision time (decided_at, not updated_at)', async () => {
    decided = [hrun(1, { decided_at: minute(-30), updated_at: minute(5) }), hrun(2, { current_state: 'expired', decided_by: null, decided_at: null })];
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shown()).toHaveLength(2));
    const row1 = document.querySelector(`[data-row-open="${idOf(1)}"]`)!.closest('tr')!;
    expect(row1).toHaveTextContent('acme/widgets');
    expect(row1.querySelector('[data-decided-by]')).toHaveTextContent('approver-001');
    expect(row1.querySelector('[data-decided-at]')).toHaveAttribute('datetime', minute(-30));
    const row2 = document.querySelector(`[data-row-open="${idOf(2)}"]`)!.closest('tr')!;
    expect(within(row2.querySelector('[data-decided-by]') as HTMLElement).getByLabelText('No approver')).toBeInTheDocument();
    // No decision event: falls back to updated_at.
    expect(row2.querySelector('[data-decided-at]')).toHaveAttribute('datetime', hrun(2).updated_at);
  });

  it('the rejected badge is red (danger), like the Audit log', () => {
    expect(stateTone('rejected')).toBe('danger');
  });

  it('chips: one radio group; changing chip queries its state from page 1 and shows its own empty state', async () => {
    const user = userEvent.setup();
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shown()).toHaveLength(25));
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(shown()).toHaveLength(30));

    const group = screen.getByRole('radiogroup', { name: 'Outcome' });
    expect(within(group).getAllByRole('radio').map(r => r.textContent)).toEqual(
      ['All', 'Executed', 'Approved', 'Rejected', 'Blocked', 'Expired', 'Failed', 'Outcome unknown']);
    fetchMock.mockClear();
    await user.click(within(group).getByRole('radio', { name: 'Rejected' }));
    expect(within(group).getByRole('radio', { name: 'Rejected' })).toHaveAttribute('aria-checked', 'true');
    expect(await screen.findByText('No rejected runs')).toBeInTheDocument();
    const runCalls = calls('/api/runs');
    expect(runCalls.length).toBeGreaterThan(0);
    expect(runCalls.every(u => u.searchParams.get('state') === 'rejected' && !u.searchParams.has('cursor'))).toBe(true);

    // Keyboard: arrows move and select.
    within(group).getByRole('radio', { name: 'Rejected' }).focus();
    await user.keyboard('{ArrowRight}');
    expect(within(group).getByRole('radio', { name: 'Blocked' })).toHaveAttribute('aria-checked', 'true');
    expect(within(group).getByRole('radio', { name: 'Blocked' })).toHaveFocus();
    expect(await screen.findByText('No blocked runs')).toBeInTheDocument();
  });

  it('live: more than one page of new decisions goes on top; rows already shown stay, in order, even past the loaded pages; the panel stays open', async () => {
    const user = userEvent.setup();
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shown()).toHaveLength(25));
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(shown()).toHaveLength(30));
    const before = shown();
    expect(before).toEqual(newestFirst(Array.from({ length: 30 }, (_, i) => i + 1)));

    await user.click(screen.getByRole('button', { name: `Open create_issue decision for agent-${pad(5)}` }));
    const dialog = await screen.findByRole('dialog', { name: 'create_issue' });
    // The pointer is over the panel now, not the list (the list would hold new rows).
    await user.hover(dialog);

    // 30 new decisions: more than a page. The two loaded pages now hold only
    // new runs and five old ones; the other 25 old rows are past them.
    decided = decided.concat(Array.from({ length: 30 }, (_, i) => hrun(100 + i)));
    const newOnes = newestFirst(Array.from({ length: 30 }, (_, i) => 100 + i));
    // The 5 s poll reads page 1 only: the 25 newest go on top.
    await act(async () => { await pollHead(); });
    await waitFor(() => expect(shown()).toEqual([...newOnes.slice(0, 25), ...before]));
    // The full refresh (60 s) brings the other 5, which go with them, above the older rows.
    await pollTick();
    await waitFor(() => expect(shown()).toEqual([...newOnes, ...before]));
    expect(screen.getByRole('dialog', { name: 'create_issue' })).toBe(dialog);
  });

  it('a single-state chip drops a row only when its state is known to have changed', () => {
    // Pure check of the list logic, with pages as the gateway would return them.
    const list = new StableHistory(true);
    const pageOf = (runs: HistoryRun[], next: string | null): HistoryResponse => ({ runs, next_cursor: next });
    const a = hrun(10, { current_state: 'approved' });
    const b = hrun(9, { current_state: 'approved' });
    const c = hrun(8, { current_state: 'approved' });
    expect(list.merge([pageOf([a, b], null), pageOf([c], null)]).map(r => r.id)).toEqual([a.id, b.id, c.id]);

    // b moved on (approved → executing): its key sits inside the loaded range
    // (between a and c) yet the server left it out, so it leaves.
    expect(list.merge([pageOf([a, c], 'more')]).map(r => r.id)).toEqual([a.id, c.id]);

    // New approvals push c past the loaded pages: it is not returned, but stays.
    const n1 = hrun(20, { current_state: 'approved' });
    const n2 = hrun(21, { current_state: 'approved' });
    expect(list.merge([pageOf([n2, n1], 'x'), pageOf([a], 'y')]).map(r => r.id)).toEqual([n2.id, n1.id, a.id, c.id]);

    // The All chip never drops a row.
    const all = new StableHistory(false);
    all.merge([pageOf([a, b], null)]);
    expect(all.merge([pageOf([a], null)]).map(r => r.id)).toEqual([a.id, b.id]);
  });

  it('error states: unreachable gateway shows the distinct state with Retry', async () => {
    handler = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    render(<Page><HistoryTable /></Page>);
    const err = await waitFor(() => {
      const el = document.querySelector('[data-error-kind="unreachable"]');
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect(within(err).getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// History: panel
// ---------------------------------------------------------------------------

function aev(seq: number, type: string, over: Record<string, unknown> = {}) {
  return {
    seq_no: seq, event_type: type, actor_id: 'agent-001', tool_name: 'create_issue',
    payload_redacted: null, metadata: {}, created_at: minute(seq), ...over,
  };
}

const VERDICTS = [
  { rule: 'circuitBreaker', outcome: 'allow' },
  { rule: 'actionClass', outcome: 'escalate', reason: 'ESCALATED_WRITE_ACTION' },
  { rule: 'resourceAllowlist', outcome: 'allow' },
];

function renderPanel(run: HistoryRun, events: unknown[]) {
  handler = (url) => {
    if (url.pathname === '/api/audit') return json(200, { events, next_cursor: null });
    throw new Error(`unexpected ${url.toString()}`);
  };
  render(<Page><HistoryDetailPanel run={run} isOpen onClose={() => {}} /></Page>);
  return screen.getByRole('dialog', { name: run.tool_name });
}

const stepTitles = (dialog: HTMLElement) => [...dialog.querySelectorAll('[data-step-title]')].map(e => e.textContent);

describe('History panel', () => {
  const approvedTrail = [
    aev(1, 'proposed', { payload_redacted: { owner: 'acme', repo: 'widgets', title: 'hmac:0123456789abcdef' } }),
    aev(2, 'escalated', { metadata: { from: 'proposed', to: 'pending_approval', reason: 'ESCALATED_WRITE_ACTION', policy: VERDICTS } }),
    aev(3, 'detail_viewed', { actor_id: 'approver-001' }),
    aev(4, 'detail_viewed', { actor_id: 'approver-002' }),
    aev(5, 'detail_viewed', { actor_id: 'approver-001' }),
    aev(6, 'approved', { actor_id: 'approver-001', metadata: { from: 'pending_approval', to: 'approved', reason: null } }),
    aev(7, 'detail_viewed', { actor_id: 'approver-003' }),
    aev(8, 'executing', { metadata: { from: 'approved', to: 'executing' } }),
    aev(9, 'executed', { metadata: { from: 'executing', to: 'executed' } }),
  ];

  it('timeline: who did each step, dot colours from auditSeverity, consecutive views grouped and expandable', async () => {
    const dialog = renderPanel(hrun(1, { updated_at: minute(50) }), approvedTrail);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect(stepTitles(dialog)).toEqual([
      'Proposed', 'Escalated', 'Viewed 3 times', 'Approved by approver-001', 'Viewed by approver-003', 'Execution started', 'Executed',
    ]);
    const severities = [...dialog.querySelectorAll('[data-step]')].map(s => s.getAttribute('data-severity'));
    expect(severities).toEqual(['neutral', 'warning', 'neutral', 'success', 'neutral', 'neutral', 'success']);
    const dots = [...dialog.querySelectorAll('[data-dot]')].map(d => d.className.match(/bg-(success|danger|warning|fg-subtle)/)![1]);
    expect(dots).toEqual(['fg-subtle', 'warning', 'fg-subtle', 'success', 'fg-subtle', 'fg-subtle', 'success']);

    const group = dialog.querySelector('[data-views-group]') as HTMLDetailsElement;
    expect(group.open).toBe(false);
    expect(within(group).getAllByRole('listitem').map(li => li.querySelector('.font-mono')!.textContent))
      .toEqual(['approver-001', 'approver-002', 'approver-001']);
  });

  it('escalated step: the reason in words and the stored verdicts, collapsed, in order', async () => {
    const dialog = renderPanel(hrun(1), approvedTrail);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const step = [...dialog.querySelectorAll('[data-step]')][1]!;
    expect(step).toHaveTextContent('Writes always need a human approval.');
    expect(step).toHaveTextContent('ESCALATED_WRITE_ACTION');
    const details = step.querySelector('[data-policy-verdicts]') as HTMLDetailsElement;
    expect(details.open).toBe(false);
    expect([...details.querySelectorAll('[data-verdict]')].map(v => v.getAttribute('data-verdict')))
      .toEqual(['circuitBreaker', 'actionClass', 'resourceAllowlist']);
  });

  it('verdicts show wherever stored (blocked step too); none stored → no list', async () => {
    const dialog = renderPanel(hrun(1, { current_state: 'blocked', decided_by: null, decided_at: null }), [
      aev(1, 'proposed'),
      aev(2, 'blocked', { metadata: { from: 'proposed', to: 'blocked', reason: 'BLOCKED_DESTRUCTIVE', policy: [{ rule: 'actionClass', outcome: 'block', reason: 'BLOCKED_DESTRUCTIVE' }] } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const steps = [...dialog.querySelectorAll('[data-step]')];
    expect(steps[0]!.querySelector('[data-policy-verdicts]')).toBeNull();
    expect(steps[1]!.querySelector('[data-verdict="actionClass"]')).toHaveTextContent('Block');
    expect(steps[1]).toHaveTextContent('BLOCKED_DESTRUCTIVE');
  });

  it('rejected by an approver: "Rejected by X" and the rejection note on that step', async () => {
    const dialog = renderPanel(hrun(1, { current_state: 'rejected', decided_by: 'approver-002' }), [
      aev(1, 'proposed'),
      aev(2, 'rejected', { actor_id: 'approver-002', metadata: { reason: 'REJECTED_BY_APPROVER', rejection_note: 'wrong repo' } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const step = [...dialog.querySelectorAll('[data-step]')][1]!;
    expect(step.querySelector('[data-step-title]')).toHaveTextContent('Rejected by approver-002');
    expect(step.querySelector('[data-rejection-note]')).toHaveTextContent('wrong repo');
    expect(dialog.querySelector('[data-decision]')).toHaveTextContent('Rejected by approver-002');
  });

  it('payload mismatch: never "Rejected by X"; says the approval was refused because the payload didn’t match', async () => {
    const dialog = renderPanel(hrun(1, { current_state: 'rejected', decided_by: null }), [
      aev(1, 'proposed'),
      aev(2, 'rejected', { actor_id: 'approver-002', metadata: { reason: 'PAYLOAD_HASH_MISMATCH' } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect(dialog).not.toHaveTextContent(/Rejected by/);
    const step = [...dialog.querySelectorAll('[data-step]')][1]!;
    expect(step).toHaveTextContent('Approval refused: the payload didn’t match');
    expect(step).toHaveTextContent(/was refused because the payload didn’t match/);
    expect(dialog.querySelector('[data-decision]')).toHaveTextContent('Approval refused');
  });

  it('decision time comes from the decision event, not updated_at; quorum from vote events', async () => {
    const dialog = renderPanel(hrun(1, { updated_at: minute(500), quorum_threshold: 2 }), [
      aev(1, 'proposed'),
      aev(2, 'quorum_vote', { actor_id: 'approver-001' }),
      aev(3, 'quorum_vote', { actor_id: 'approver-002' }),
      aev(4, 'approved', { actor_id: 'approver-002' }),
      aev(9, 'executed'),
    ]);
    const decision = await waitFor(() => {
      const el = dialog.querySelector('[data-decision] time');
      expect(el).not.toBeNull();
      return el!;
    });
    expect(decision).toHaveAttribute('datetime', minute(4));
    expect(dialog).toHaveTextContent('2 of 2');
  });

  it('copy buttons confirm; payload shows key: value with masked values; link filters Audit by correlation_id', async () => {
    const user = userEvent.setup();
    const r = hrun(1);
    const dialog = renderPanel(r, approvedTrail);
    await waitFor(() => expect(dialog.querySelector('[data-payload-fields]')).not.toBeNull());
    expect(dialog.querySelector('[data-field="owner"]')).toHaveTextContent('owner: acme');
    expect(dialog.querySelector('[data-field="title"] [data-masked]')).toHaveTextContent('masked');
    expect(dialog).not.toHaveTextContent('unrecognized field');

    const copy = within(dialog).getByRole('button', { name: 'Copy run ID' });
    await user.click(copy);
    expect(await navigator.clipboard.readText()).toBe(r.correlation_id);
    expect(copy.parentElement!.querySelector('[role="status"]')).toHaveTextContent('Copied.');

    expect(within(dialog).getByRole('link', { name: /View in audit log/ }))
      .toHaveAttribute('href', `/audit?correlation_id=${r.correlation_id}`);
  });
});

// ---------------------------------------------------------------------------
// Audit: chain banner
// ---------------------------------------------------------------------------

const CHAIN_OK = {
  head_seq_no: 42, head_event_hash: 'ab'.repeat(32), head_event_type: 'approved', head_created_at: null,
  head_matches_events_table: true, checked_at: '2026-01-01T00:00:00.000Z', note: 'n',
};
const chainState = () => document.querySelector('[data-chain-state]')?.getAttribute('data-chain-state');

function renderBanner() {
  return render(<SWRConfig value={SWR_TEST_CONFIG}><ChainStatusBanner /></SWRConfig>);
}

describe('Chain banner', () => {
  it('checking before the first answer: never green by default', async () => {
    handler = () => new Promise<Response>(() => {});
    renderBanner();
    expect(chainState()).toBe('checking');
    expect(document.querySelector('[data-chain-status="ok"]')).toBeNull();
  });

  it('passed: head seq, checked-at, copyable head hash; says head check only and names verify-chain', async () => {
    const user = userEvent.setup();
    handler = () => json(200, CHAIN_OK);
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    const banner = document.querySelector('[data-chain-state]')!;
    expect(banner).toHaveTextContent('#42');
    expect(banner.querySelector('time')).toHaveAttribute('datetime', CHAIN_OK.checked_at);
    expect(banner).toHaveTextContent(/head check only/);
    expect(banner).toHaveTextContent(/verify-chain/);
    expect(banner).not.toHaveTextContent(/verified/i);
    await user.click(screen.getByRole('button', { name: 'Copy head hash' }));
    expect(await navigator.clipboard.readText()).toBe(CHAIN_OK.head_event_hash);
    expect(within(banner as HTMLElement).getByText('Copied.')).toBeInTheDocument();
  });

  it.each([
    ['mismatch', () => json(200, { ...CHAIN_OK, head_matches_events_table: false }), /FAILED at seq #42/],
    ['missing head', () => json(503, { error: 'CHAIN_HEAD_MISSING' }), /FAILED: chain head is missing/],
  ])('failed (%s)', async (_l, h, text) => {
    handler = h;
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('failed'));
    expect(screen.getByRole('alert')).toHaveTextContent(text);
  });

  it.each([
    ['head_event_exists', { head_seq_no: 42, newest_seq_no: 41 }, 'The chain head points at event #42, but no event with that number exists.'],
    ['head_hash_matches', { head_seq_no: 42, newest_seq_no: 42 }, 'The chain head’s hash doesn’t match the hash stored on event #42.'],
    ['head_is_newest', { head_seq_no: 42, newest_seq_no: 45 }, 'Events up to #45 exist, but the chain head stops at #42.'],
    ['head_is_newest', { head_seq_no: 0, newest_seq_no: 3 }, 'The chain head is still at the start (#0), but events up to #3 exist.'],
    [null, { head_seq_no: 42 }, 'The chain head doesn’t match the events table.'],
  ])('failed check %s: says exactly which condition failed', async (failed_check, over, sentence) => {
    handler = () => json(200, { ...CHAIN_OK, ...over, head_matches_events_table: false, failed_check });
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('failed'));
    expect(document.querySelector('[data-chain-failure]')).toHaveTextContent(sentence);
    expect(screen.getByRole('alert')).toHaveTextContent(`Chain head check FAILED at seq #${over.head_seq_no}.`);
    expect(screen.getByRole('alert')).toHaveTextContent(/verify-chain/);
  });

  it('passed wording names the two things checked and says it is not a full chain walk', async () => {
    handler = () => json(200, { ...CHAIN_OK, newest_seq_no: 42, failed_check: null });
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    const banner = document.querySelector('[data-chain-state]')!;
    expect(banner).toHaveTextContent('The chain head is the newest event in the log, and its hash matches the hash stored on that event.');
    expect(banner).toHaveTextContent(/not a walk of the whole chain/);
    expect(banner).not.toHaveTextContent(/verified/i);
  });

  it('unavailable on an error, including a failed refresh after a pass (stale data is never green)', async () => {
    let fail = false;
    handler = () => fail ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : json(200, CHAIN_OK);
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    fail = true;
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(chainState()).toBe('unavailable'));
    expect(document.querySelector('[data-chain-state]')).toHaveTextContent(/Can.t reach the Pactra gateway/);
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });

  it('green expires without any new response (fake timers): it turns to "Checking" and asks again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let answered = false;
    handler = () => {
      if (answered) return new Promise<Response>(() => {}); // later checks never answer
      answered = true;
      return json(200, CHAIN_OK);
    };
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    const before = calls('/api/audit/chain-status').length;

    await act(async () => { vi.advanceTimersByTime(CHAIN_FRESH_MS - 5_000); });
    expect(chainState()).toBe('passed');
    await act(async () => { vi.advanceTimersByTime(10_000); });
    expect(chainState()).toBe('checking');
    expect(document.querySelector('[data-chain-status="ok"]')).toBeNull();
    expect(calls('/api/audit/chain-status').length).toBeGreaterThan(before);
  });

  it('a background tab coming back with stale data and no error shows "Checking" and refetches, not "Unavailable"', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let answered = false;
    handler = () => {
      if (answered) return new Promise<Response>(() => {});
      answered = true;
      return json(200, CHAIN_OK);
    };
    renderBanner();
    await waitFor(() => expect(chainState()).toBe('passed'));
    const before = calls('/api/audit/chain-status').length;

    // The tab was hidden: time passed but no timer ran.
    vi.setSystemTime(Date.now() + CHAIN_FRESH_MS * 3);
    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')); });

    await waitFor(() => expect(chainState()).toBe('checking'));
    expect(calls('/api/audit/chain-status').length).toBeGreaterThan(before);
  });
});

// ---------------------------------------------------------------------------
// Audit: table and filters
// ---------------------------------------------------------------------------

function auditEvent(seq: number) {
  return {
    seq_no: seq, action_run_id: 'r', event_type: seq % 2 ? 'approved' : 'rejected', actor_id: 'approver-001',
    tool_name: `tool-${seq}`, payload_redacted: { owner: 'acme' }, metadata: { reason: `R${seq}` },
    created_at: minute(seq), event_hash: String(seq % 10).repeat(64), prev_event_hash: String((seq - 1) % 10).repeat(64),
  };
}

describe('Audit table', () => {
  it('rows expand by keyboard with metadata, payload and both hashes (copyable); they stay open across refresh and Load more', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    const log = [1, 2, 3, 4, 5];
    handler = (url) => {
      const cursor = url.searchParams.get('cursor');
      const below = cursor === null ? Infinity : Number(cursor);
      const rows = log.filter(n => n < below).sort((x, y) => y - x);
      const page = rows.slice(0, 2);
      return json(200, { events: page.map(auditEvent), next_cursor: rows.length > 2 ? String(page[page.length - 1]) : null });
    };
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={{}} /></SWRConfig>);
    const toggle = await screen.findByRole('button', { name: 'Event 4 details' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    toggle.focus();
    await user.keyboard('{Enter}');
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    const detail = document.getElementById(toggle.getAttribute('aria-controls')!)!;
    expect(detail).toHaveTextContent('"reason": "R4"');
    expect(detail).toHaveTextContent('"owner": "acme"');
    expect(detail).toHaveTextContent('4'.repeat(64));
    expect(detail).toHaveTextContent('3'.repeat(64));
    await user.click(within(detail).getByRole('button', { name: 'Copy event hash for event 4' }));
    expect(await navigator.clipboard.readText()).toBe('4'.repeat(64));
    await user.click(within(detail).getByRole('button', { name: 'Copy previous hash for event 4' }));
    expect(await navigator.clipboard.readText()).toBe('3'.repeat(64));

    // Open event 5 too (by click).
    await user.click(screen.getByRole('button', { name: 'Event 5 details' }));

    // A new event + the 30s refresh of page 1 ([6, 5]). Focus and pointer are
    // on the log, so 6 waits above it; nothing moves and 4 and 5 stay open.
    log.push(6);
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    const showNew = await screen.findByRole('button', { name: 'Show 1 new event' });
    expect(screen.queryByText('tool-6')).toBeNull();
    expect(screen.getByRole('button', { name: 'Event 4 details' })).toHaveAttribute('aria-expanded', 'true');
    await user.click(showNew);
    await screen.findByText('tool-6');
    expect(screen.getByRole('button', { name: 'Event 6 details' })).toHaveFocus();
    expect(screen.getByRole('button', { name: 'Event 5 details' })).toHaveAttribute('aria-expanded', 'true');
    expect(document.querySelector('[data-detail-for="5"]')).not.toBeNull();
    // Page 1's earlier copy is kept until the full refresh, so 4 stays, still open.
    expect(screen.getByRole('button', { name: 'Event 4 details' })).toHaveAttribute('aria-expanded', 'true');

    // Load more brings the next page; 4 and 5 still open, each shown once; another row opens with Space.
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    const t3 = await screen.findByRole('button', { name: 'Event 3 details' });
    expect(screen.getAllByRole('button', { name: 'Event 4 details' })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Event 4 details' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('button', { name: 'Event 5 details' })).toHaveAttribute('aria-expanded', 'true');
    t3.focus();
    await user.keyboard(' ');
    expect(t3).toHaveAttribute('aria-expanded', 'true');
  });

  it('every event is its own row (no grouping), newest first', async () => {
    handler = () => json(200, { events: [auditEvent(3), { ...auditEvent(2), event_type: 'detail_viewed' }, { ...auditEvent(1), event_type: 'detail_viewed' }], next_cursor: null });
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={{}} /></SWRConfig>);
    await screen.findByText('tool-3');
    expect([...document.querySelectorAll('[data-seq]')].map(r => r.getAttribute('data-seq'))).toEqual(['3', '2', '1']);
  });
});

describe('M6: Audit keeps the "Show N new" slot in every state that shows the table or the empty card', () => {
  const firstIsSlot = () => {
    const root = document.querySelector('[data-hold-root]')!;
    return root.firstElementChild?.querySelector('[data-new-rows]') ?? null;
  };

  it('loading, loaded and empty: the slot is always first, the same element, so the table never moves', async () => {
    let release: () => void = () => {};
    let events = [auditEvent(2), auditEvent(1)];
    handler = () => new Promise<Response>(r => { release = () => r(json(200, { events, next_cursor: null })); });
    const { rerender } = render(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={{}} /></SWRConfig>);
    await waitFor(() => expect(document.querySelector('[data-skeleton-row]')).not.toBeNull());
    const slot = firstIsSlot();
    expect(slot).not.toBeNull();
    await act(async () => { release(); });
    await screen.findByText('tool-2');
    expect(firstIsSlot()).toBe(slot);

    // A filter with no matches: loading, then the empty card, the slot still first.
    events = [];
    rerender(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={{ actor_id: 'nobody' }} /></SWRConfig>);
    await waitFor(() => expect(document.querySelector('[data-skeleton-row]')).not.toBeNull());
    expect(firstIsSlot()).toBe(slot);
    await act(async () => { release(); });
    await screen.findByText('No events match these filters');
    expect(screen.getByText('Clear a filter to see more.')).toBeInTheDocument();
    expect(firstIsSlot()).toBe(slot);
  });
});

describe('M11: Audit empty states say what happened and what to do', () => {
  it.each([
    [{}, 'No audit events', 'The audit log has no events.'],
    [{ event_type: 'approved' }, 'No events match these filters', 'Clear a filter to see more.'],
    [{ correlation_id: '00000000-0000-4000-9000-000000000001' }, 'No audit events', 'This run has no events in the log, or it was removed by retention.'],
  ])('filters %j: "%s" / "%s"', async (filters, title, description) => {
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={filters} /></SWRConfig>);
    expect(await screen.findByText(title)).toBeInTheDocument();
    expect(screen.getByText(description)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/yet\./);
  });
});

describe('Audit correlation_id filter', () => {
  const CORR = '00000000-0000-4000-9000-000000000001';

  it('read from the URL, sent with the query, shown as a removable chip', async () => {
    const user = userEvent.setup();
    mockSearch = `correlation_id=${CORR}`;
    handler = () => json(200, { events: [auditEvent(1)], next_cursor: null });
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditFilters /></SWRConfig>);
    await screen.findByText('tool-1');
    expect(calls('/api/audit').every(u => u.searchParams.get('correlation_id') === CORR)).toBe(true);
    const chip = document.querySelector('[data-correlation-chip="valid"]')!;
    expect(chip).toHaveTextContent(CORR);
    await user.click(within(chip as HTMLElement).getByRole('button', { name: 'Remove run filter' }));
    expect(replace).toHaveBeenCalledWith('/audit', { scroll: false });
  });

  it('an invalid value sends no request and says why', async () => {
    mockSearch = 'correlation_id=not-a-uuid';
    handler = () => json(200, { events: [], next_cursor: null });
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditFilters /></SWRConfig>);
    expect(document.querySelector('[data-correlation-chip="invalid"]')).toHaveTextContent('not-a-uuid');
    expect(document.querySelector('[data-invalid-run-filter]')).not.toBeNull();
    await new Promise(r => setTimeout(r, 50));
    expect(calls('/api/audit')).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Step 3 polish: chips, system actors, block sentences, one date format
// ---------------------------------------------------------------------------

describe('Outcome chips styling', () => {
  it('no tick icon; selected is filled with heavier text; others get a hover; radio semantics and focus ring stay', async () => {
    const user = userEvent.setup();
    render(<Page><HistoryTable /></Page>);
    const group = screen.getByRole('radiogroup', { name: 'Outcome' });
    const radios = within(group).getAllByRole('radio');
    expect(group.querySelector('svg')).toBeNull();

    const selected = within(group).getByRole('radio', { name: 'All' });
    expect(selected).toHaveAttribute('aria-checked', 'true');
    expect(selected.className).toMatch(/\bbg-brand-violet\b/);
    expect(selected.className).toMatch(/\btext-on-brand\b/);
    expect(selected.className).toMatch(/\bfont-semibold\b/); // weight, not colour alone

    for (const r of radios.filter(r => r !== selected)) {
      expect(r).toHaveAttribute('aria-checked', 'false');
      expect(r.className).toMatch(/\bfont-medium\b/);
      expect(r.className).not.toMatch(/(^|\s)bg-brand-violet(\s|$)/);
      expect(r.className).toMatch(/hover:bg-brand-violet\/10/);
    }
    for (const r of radios) {
      expect(r.className).toMatch(/focus-visible:ring-2/);
      // The reserved-width copy is visual only: the accessible name is just the label.
      expect(r.getAttribute('data-label')).toBe(r.textContent);
    }

    await user.click(within(group).getByRole('radio', { name: 'Expired' }));
    const expired = within(group).getByRole('radio', { name: 'Expired' });
    expect(expired.className).toMatch(/\bfont-semibold\b/);
    expect(within(group).getByRole('radio', { name: 'All' }).className).toMatch(/\bfont-medium\b/);
    expect(expired).toHaveAttribute('tabindex', '0');
  });
});

const actorOf = (step: Element) => step.querySelector('[data-step-actor]');

describe('C3: a step whose title names the person has no second line repeating the ID', () => {
  it.each([
    ['approved', {}, 'Approved by approver-002'],
    ['rejected', { metadata: { reason: 'REJECTED_BY_APPROVER' } }, 'Rejected by approver-002'],
    ['quorum_vote', {}, 'Vote by approver-002'],
    ['evidence_exported', {}, 'Evidence exported by approver-002'],
  ])('%s', async (type, over, title) => {
    const dialog = renderPanel(hrun(1), [aev(1, 'proposed'), aev(2, type, { actor_id: 'approver-002', ...over })]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const step = [...dialog.querySelectorAll('[data-step]')][1]!;
    expect(step.querySelector('[data-step-title]')).toHaveTextContent(title);
    expect(actorOf(step)).toBeNull();
    expect(step.textContent!.split('approver-002')).toHaveLength(2);
  });
});

describe('Timeline actors for gateway decisions', () => {
  it('escalated, blocked and auto-allow show "Policy engine"; expired and failed-from-pending show "Gateway"; people keep their IDs', async () => {
    const events = [
      aev(1, 'proposed'),
      aev(2, 'escalated', { metadata: { from: 'proposed', to: 'pending_approval', reason: 'ESCALATED_WRITE_ACTION' } }),
      aev(3, 'detail_viewed', { actor_id: 'approver-002' }),
      aev(4, 'expired', { metadata: { from: 'pending_approval', to: 'expired', reason: 'APPROVAL_EXPIRED' } }),
    ];
    const stored = JSON.parse(JSON.stringify(events));
    const dialog = renderPanel(hrun(1, { current_state: 'expired', decided_by: null, decided_at: null }), events);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const steps = [...dialog.querySelectorAll('[data-step]')];
    // C3: "Viewed by approver-002" names the person in its title, so there's no second line repeating the ID.
    expect(steps.map(s => actorOf(s)?.textContent)).toEqual(['agent-001', 'Policy engine', undefined, 'Gateway']);
    expect(steps[2]!.querySelector('[data-step-title]')).toHaveTextContent(/^Viewed by approver-002$/);
    expect(steps.map(s => actorOf(s)?.getAttribute('data-step-actor'))).toEqual(['identity', 'system', undefined, 'system']);
    expect(actorOf(steps[1]!)!.className).not.toMatch(/font-mono/);
    expect(events).toEqual(stored); // display only: the events are not rewritten
  });

  it('blocked → "Policy engine"; executing from proposed → "Policy engine"; executing from approved and executed keep the stored actor', async () => {
    const dialog = renderPanel(hrun(1, { current_state: 'blocked', decided_by: null, decided_at: null }), [
      aev(1, 'proposed'),
      aev(2, 'blocked', { metadata: { from: 'proposed', to: 'blocked', reason: 'BLOCKED_SCHEMA_INVALID' } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect([...dialog.querySelectorAll('[data-step]')].map(s => actorOf(s)?.textContent)).toEqual(['agent-001', 'Policy engine']);
  });

  it.each([
    ['executing', { from: 'proposed', to: 'executing' }, 'Policy engine'],
    ['executing', { from: 'approved', to: 'executing' }, 'agent-001'],
    ['failed', { from: 'pending_approval', to: 'failed', reason: 'CATALOG_CHANGED' }, 'Gateway'],
    ['failed', { from: 'executing', to: 'failed' }, 'agent-001'],
    ['executed', { from: 'executing', to: 'executed' }, 'agent-001'],
  ])('%s %j → %s', async (type, metadata, expected) => {
    const dialog = renderPanel(hrun(1), [aev(1, 'proposed'), aev(2, type, { metadata })]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect(actorOf([...dialog.querySelectorAll('[data-step]')][1]!)).toHaveTextContent(expected);
  });

  it('the Audit log still shows the stored actor_id for those events', async () => {
    handler = () => json(200, { events: [{ ...auditEvent(2), event_type: 'blocked', actor_id: 'agent-007' }], next_cursor: null });
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={{}} /></SWRConfig>);
    const row = (await screen.findByText('tool-2')).closest('tr')!;
    expect(row).toHaveTextContent('agent-007');
    expect(row).not.toHaveTextContent('Policy engine');
  });
});

// Every BLOCKED_* code the gateway defines (read from its source, a fixed repo file).
const GATEWAY_CODES = readFileSync(join(__dirname, '../../gateway/src/errors/codes.ts'), 'utf8');
const BLOCKED_CODES = [...new Set(GATEWAY_CODES.match(/BLOCKED_[A-Z_]{1,60}/g) ?? [])];

describe('Blocked step reasons', () => {
  it('found the gateway’s BLOCKED_* codes', () => {
    expect(BLOCKED_CODES).toEqual(expect.arrayContaining([
      'BLOCKED_CIRCUIT_OPEN', 'BLOCKED_DESTRUCTIVE', 'BLOCKED_SCHEMA_INVALID',
      'BLOCKED_RESOURCE_NOT_ALLOWED', 'BLOCKED_ESCALATION_CAP', 'BLOCKED_IDEMPOTENCY_GRIND',
    ]));
  });

  it.each(BLOCKED_CODES)('%s: a plain sentence, then the code in small text', async (code) => {
    const sentence = reasonText(code);
    expect(sentence).toMatch(/^[A-Z].{10,200}\.$/);
    const dialog = renderPanel(hrun(1, { current_state: 'blocked', decided_by: null, decided_at: null }), [
      aev(1, 'proposed'),
      aev(2, 'blocked', { metadata: { from: 'proposed', to: 'blocked', reason: code } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const reason = [...dialog.querySelectorAll('[data-step]')][1]!.querySelector('[data-step-reason]')!;
    expect(reason.textContent).toBe(`${sentence} ${code}`);
    const codeEl = reason.querySelector('code')!;
    expect(codeEl.textContent).toBe(code);
    expect(codeEl.className).toMatch(/text-\[11px\]/);
  });

  it('a code with no sentence shows the code alone', async () => {
    const dialog = renderPanel(hrun(1, { current_state: 'blocked', decided_by: null, decided_at: null }), [
      aev(1, 'proposed'),
      aev(2, 'blocked', { metadata: { from: 'proposed', to: 'blocked', reason: 'SOMETHING_NEW' } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect(dialog.querySelector('[data-step-reason]')!.textContent).toBe('SOMETHING_NEW');
  });
});

describe('One date format', () => {
  it('month, day and time with seconds; the year only when it is not this year', () => {
    const now = new Date(2026, 11, 25, 12);
    const same = formatDateTime(new Date(2026, 2, 4, 9, 5, 7), now);
    const other = formatDateTime(new Date(2025, 2, 4, 9, 5, 7), now);
    expect(same).not.toContain('2026');
    expect(same).toMatch(/07/); // seconds
    expect(other).toContain('2025');
  });

  it('the History table decision time', async () => {
    decided = [hrun(1, { decided_at: minute(-30) })];
    render(<Page><HistoryTable /></Page>);
    expect((await screen.findAllByText(formatDateTime(minute(-30)))).length).toBeGreaterThan(0);
    expect(document.querySelector('time[data-decided-at]')).toHaveTextContent(formatDateTime(minute(-30)));
  });

  it('the timeline step time', async () => {
    const dialog = renderPanel(hrun(1), [aev(1, 'proposed')]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect(dialog.querySelector('[data-step] time')).toHaveTextContent(formatDateTime(minute(1)));
  });

  it('the Audit log row time', async () => {
    handler = () => json(200, { events: [auditEvent(3)], next_cursor: null });
    render(<SWRConfig value={SWR_TEST_CONFIG}><AuditTable filters={{}} /></SWRConfig>);
    const row = (await screen.findByText('tool-3')).closest('tr')!;
    expect(row.querySelector('time')).toHaveTextContent(formatDateTime(minute(3)));
  });

  it('no component formats dates on its own (Queue, History, Audit and layout all go through formatDateTime)', () => {
    const root = join(__dirname, '..');
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.tsx?$/.test(name)) files.push(p);
      }
    };
    for (const d of ['components', 'app', 'lib']) walk(join(root, d));
    const offenders = files
      .filter(f => !f.endsWith(join('lib', 'datetime.ts')))
      .filter(f => /toLocale(Date|Time)?String\(|Intl\.DateTimeFormat/.test(readFileSync(f, 'utf8')));
    expect(offenders).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Fixes: reason sentences for every audit-metadata code, wrapping target
// ---------------------------------------------------------------------------

// Every code the gateway writes to audit metadata.reason, with the event it lands on.
const METADATA_REASONS: Array<[code: string, eventType: string]> = [
  ['APPROVAL_EXPIRED', 'expired'],
  ['REJECTED_BY_APPROVER', 'rejected'],
  ['CATALOG_CHANGED', 'failed'],
  ['EXECUTION_FAILED', 'failed'],
  ['EXECUTION_OUTCOME_UNKNOWN', 'outcome_unknown'],
  ['NOT_EXECUTED', 'failed'],
  ['QUORUM_NOT_MET', 'failed'],
  ['PAYLOAD_HASH_MISMATCH', 'failed'],
  ['BLOCKED_RESOURCE_NOT_ALLOWED', 'failed'],
  ['BLOCKED_CIRCUIT_OPEN', 'failed'],
  ['IDEMPOTENCY_KEY_PAYLOAD_MISMATCH', 'idempotency_mismatch'],
  ['IDEMPOTENCY_MISMATCH_CAP', 'idempotency_mismatch_capped'],
];

describe('Reason codes in the timeline', () => {
  it('every listed code is a real gateway ReasonCode', () => {
    for (const [code] of METADATA_REASONS) expect(GATEWAY_CODES).toContain(`${code} = '${code}'`);
    expect(GATEWAY_CODES).toContain("PAYLOAD_INTEGRITY_FAILED = 'PAYLOAD_INTEGRITY_FAILED'");
    expect(reasonText('PAYLOAD_INTEGRITY_FAILED')).toMatch(/integrity check/);
  });

  it.each(METADATA_REASONS)('%s on a %s step: a plain sentence, with the code still visible', async (code, eventType) => {
    const sentence = reasonText(code, eventType);
    expect(sentence).toMatch(/^[A-Z].{10,240}\.$/);
    const dialog = renderPanel(hrun(1), [aev(1, 'proposed'), aev(2, eventType, { metadata: { reason: code } })]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const reason = [...dialog.querySelectorAll('[data-step]')][1]!.querySelector('[data-step-reason]')!;
    expect(reason.textContent).toBe(`${sentence} ${code}`);
    expect(reason.querySelector('code')).toHaveTextContent(code);
  });

  it('the same code reads differently where it means something different (executor re-check vs policy block)', () => {
    expect(reasonText('BLOCKED_RESOURCE_NOT_ALLOWED', 'failed')).toMatch(/^Right before running/);
    expect(reasonText('BLOCKED_RESOURCE_NOT_ALLOWED', 'blocked')).toMatch(/^The target isn’t on/);
    expect(reasonText('PAYLOAD_HASH_MISMATCH', 'failed')).toMatch(/integrity check/);
  });

  it('a rejected mismatch names the approver and the attempt count, with the code visible', async () => {
    const dialog = renderPanel(hrun(1, { current_state: 'rejected', decided_by: null }), [
      aev(1, 'proposed'),
      aev(2, 'rejected', { actor_id: 'approver-002', metadata: { reason: 'PAYLOAD_HASH_MISMATCH', strikes: 3 } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    const reason = dialog.querySelector('[data-step-reason]')!;
    expect(reason).toHaveTextContent('The approval by approver-002 was refused because the payload didn’t match what was approved (attempt 3 with a different payload). Nothing ran.');
    expect(reason.querySelector('code')).toHaveTextContent('PAYLOAD_HASH_MISMATCH');
  });

  it('run-scoped non-transition events get readable titles, not raw event types', async () => {
    const dialog = renderPanel(hrun(1), [
      aev(1, 'proposed'),
      aev(2, 'approval_hash_mismatch', { actor_id: 'approver-001' }),
      aev(3, 'idempotency_mismatch', { metadata: { reason: 'IDEMPOTENCY_KEY_PAYLOAD_MISMATCH' } }),
    ]);
    await waitFor(() => expect(dialog.querySelector('[data-timeline]')).not.toBeNull());
    expect(stepTitles(dialog)).toEqual(['Proposed', 'Approval attempt with a different payload', 'Retry with a different payload refused']);
  });
});

describe('History target column', () => {
  it('shows the full target, breakable after each "/", instead of truncating it', async () => {
    decided = [hrun(1, { target: 'demo-org/demo-repo' })];
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(document.querySelector('[data-target]')).not.toBeNull());
    const target = document.querySelector('[data-target]') as HTMLElement;
    expect(target).toHaveTextContent('demo-org/demo-repo');
    expect(target.innerHTML).toBe('demo-org/<wbr>demo-repo');
    expect(target.className).toMatch(/overflow-wrap:anywhere/);
    expect(target.closest('td')!.className).not.toMatch(/truncate/);
  });

  it('M3: tool and agent wrap in full (tool after each "_"); only Decided by truncates, with its full value as a tooltip; the folded time stays on one line', async () => {
    decided = [hrun(1, { tool_name: 'create_pull_request', actor_id: 'qa-agent-with-a-very-long-identifier-end', decided_by: 'approver-with-a-long-id' })];
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(document.querySelector('[data-row-open]')).not.toBeNull());
    const open = document.querySelector('[data-row-open]') as HTMLElement;
    expect(open).toHaveTextContent('create_pull_request');
    expect(open.querySelectorAll('wbr').length).toBe(2);
    expect(open.className).toContain('[overflow-wrap:anywhere]');
    const row = open.closest('tr')!;
    const agent = within(row).getByText('qa-agent-with-a-very-long-identifier-end');
    expect(agent.className).toContain('[overflow-wrap:anywhere]');
    for (const el of [open, open.closest('td')!, agent]) expect(el.className).not.toMatch(/truncate/);
    const by = row.querySelector('[data-decided-by]') as HTMLElement;
    expect(by.className).toMatch(/truncate/);
    expect(by.getAttribute('title')).toContain('approver-with-a-long-id');
    expect((row.querySelector('[data-decided-at-folded]') as HTMLElement).className).toContain('whitespace-nowrap');
  });
});
