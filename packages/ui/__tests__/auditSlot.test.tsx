import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import { AuditFilters } from '@/components/audit/AuditFilters';
import { leaveTable } from './helpers/poll';

// Audit: the "Show N new events" slot sits in the filter row, and the hold
// area covers filters and table, so going from the table to the button keeps
// new rows waiting.

let mockSearch = '';
vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(mockSearch),
  usePathname: () => '/audit',
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function auditEvent(seq: number) {
  return {
    seq_no: seq, action_run_id: 'r', event_type: 'approved', actor_id: 'approver-001', tool_name: `tool-${seq}`,
    payload_redacted: {}, metadata: {}, created_at: '2026-01-01T00:00:00.000Z',
    event_hash: String(seq % 10).repeat(64), prev_event_hash: String((seq + 9) % 10).repeat(64),
  };
}

let handler: (url: URL) => Response | Promise<Response>;
beforeEach(() => {
  mockSearch = '';
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) =>
    handler(new URL(String(input), 'http://localhost'))));
});
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

const renderFilters = () => render(<SWRConfig value={SWR_TEST_CONFIG}><AuditFilters /></SWRConfig>);

/** Where the slot is, checked the same way in every state. */
function expectSlotBesideFilters() {
  const roots = document.querySelectorAll('[data-hold-root]');
  expect(roots).toHaveLength(1);
  const root = roots[0]!;
  const host = document.querySelector('[data-new-rows-slot]')!;
  expect(host).not.toBeNull();
  // In the filter row, after the event-type select, inside the hold area.
  const row = host.parentElement!;
  const select = screen.getByRole('combobox', { name: 'Filter by event type' });
  expect(row.contains(select)).toBe(true);
  const kids = [...row.children];
  expect(kids.indexOf(host)).toBe(kids.indexOf(select) + 1);
  const chip = document.querySelector('[data-correlation-chip]');
  if (chip) expect(kids.indexOf(chip)).toBe(kids.indexOf(host) + 1);
  expect(root.contains(host)).toBe(true);
  expect(root.firstElementChild).toBe(row);
  return host;
}

describe('the slot is in the filter row and inside the hold area', () => {
  it('loading → loaded → refresh error → filter loading → empty: one slot, same spot, never above the table', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    let release: () => void = () => {};
    let answer: () => Response = () => json(200, { events: [auditEvent(2), auditEvent(1)], next_cursor: null });
    handler = () => new Promise<Response>(r => { release = () => r(answer()); });
    renderFilters();

    await waitFor(() => expect(document.querySelector('[data-skeleton-row]')).not.toBeNull());
    const host = expectSlotBesideFilters();
    await waitFor(() => expect(host.querySelector('[data-new-rows]')).not.toBeNull());
    expect(document.querySelectorAll('[data-new-rows]')).toHaveLength(1);

    await act(async () => { release(); });
    await screen.findByText('tool-2');
    expect(expectSlotBesideFilters()).toBe(host);
    expect(host.querySelector('[data-new-rows]')).not.toBeNull();

    // The refresh fails: rows stay with the compact error; the slot doesn't move.
    answer = () => json(500, { error: 'internal' });
    handler = () => answer();
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    await screen.findByText('Couldn’t refresh the audit log. Showing the last loaded events.');
    expect(expectSlotBesideFilters()).toBe(host);
    expect(document.querySelectorAll('[data-new-rows]')).toHaveLength(1);

    // A filter with no matches: loading, then the empty card.
    answer = () => json(200, { events: [], next_cursor: null });
    handler = () => new Promise<Response>(r => { release = () => r(answer()); });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.selectOptions(screen.getByRole('combobox', { name: 'Filter by event type' }), 'blocked');
    await act(async () => { release(); });
    await screen.findByText('No events match these filters');
    expect(expectSlotBesideFilters()).toBe(host);
    expect(host.querySelector('[data-new-rows]')).not.toBeNull();
  });

  it('first load fails (full error card): the slot spot is still there', async () => {
    handler = () => json(500, { error: 'internal' });
    renderFilters();
    await screen.findByText('Couldn’t load the audit log.');
    expectSlotBesideFilters();
  });

  it('invalid run filter (no table): the empty slot spot is still there', () => {
    mockSearch = 'correlation_id=not-a-uuid';
    handler = () => json(200, { events: [], next_cursor: null });
    renderFilters();
    expect(document.querySelector('[data-invalid-run-filter]')).not.toBeNull();
    const host = expectSlotBesideFilters();
    expect(host.querySelector('[data-new-rows]')).toBeNull();
  });

  it('valid run filter: the slot sits between the select and the chip', async () => {
    mockSearch = 'correlation_id=00000000-0000-4000-9000-000000000001';
    handler = () => json(200, { events: [auditEvent(1)], next_cursor: null });
    renderFilters();
    await screen.findByText('tool-1');
    expect(document.querySelector('[data-correlation-chip="valid"]')).not.toBeNull();
    expectSlotBesideFilters();
  });

  it('the spot keeps its size: fixed height and width, never shrinks', async () => {
    handler = () => json(200, { events: [], next_cursor: null });
    renderFilters();
    const host = document.querySelector('[data-new-rows-slot]')!;
    for (const c of ['h-8', 'w-56', 'shrink-0', 'ml-auto']) expect(host).toHaveClass(c);
    // Let the request finish: fetchJsonShared shares in-flight requests across tests.
    await screen.findByText('No audit events');
  });
});

describe('holding new events with the slot beside the filters', () => {
  function setup() {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    const log = [1, 2, 3];
    handler = () => json(200, { events: [...log].sort((a, b) => b - a).map(auditEvent), next_cursor: null });
    renderFilters();
    return { log, user: userEvent.setup({ advanceTimers: vi.advanceTimersByTime }) };
  }
  const shown = () => [...document.querySelectorAll('[data-seq]')].map(r => Number(r.getAttribute('data-seq')));

  it('pointer goes from a row to the button: still held; the button shows them and focuses the first row', async () => {
    const { log, user } = setup();
    await screen.findByText('tool-3');
    await user.hover(screen.getByText('tool-2'));
    log.push(4);
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    const button = await screen.findByRole('button', { name: 'Show 1 new event' });
    expect(document.querySelector('[data-new-rows-slot]')!.contains(button)).toBe(true);
    // Moving across the gap to the button doesn't leave the hold area.
    await user.hover(screen.getByRole('combobox', { name: 'Filter by event type' }));
    await user.hover(button);
    expect(shown()).toEqual([3, 2, 1]);
    await user.click(button);
    await waitFor(() => expect(shown()).toEqual([4, 3, 2, 1]));
    expect(screen.getByRole('button', { name: 'Event 4 details' })).toHaveFocus();
  });

  it('leaving filters and table lets them in on their own', async () => {
    const { log, user } = setup();
    await screen.findByText('tool-3');
    await user.hover(screen.getByText('tool-2'));
    log.push(4);
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    await screen.findByRole('button', { name: 'Show 1 new event' });
    await leaveTable();
    await waitFor(() => expect(shown()).toEqual([4, 3, 2, 1]));
    expect(document.querySelector('[data-new-rows]')).toHaveAttribute('data-new-rows', '0');
  });

  it('pointer and focus elsewhere: new events go straight on top', async () => {
    const { log } = setup();
    await screen.findByText('tool-3');
    log.push(4);
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    await waitFor(() => expect(shown()).toEqual([4, 3, 2, 1]));
  });
});
