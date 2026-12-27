import { render, screen, waitFor, within, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { RunsTable, pagesToRefresh, QUEUE_REFRESH_MS, QUEUE_FULL_REFRESH_MS, QUEUE_URL } from '@/components/queue/RunsTable';
import type { RunsPage } from '@/lib/queuePage';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { loadedRuns, resetLoadedRuns } from '@/lib/loadedRuns';
import { pollTick, queueFullRefresh, leaveTable } from './helpers/poll';

// R2/R3: what the Queue re-reads on each poll, and how rows behave while the
// pointer or focus is on the table.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Pending approvals</h1>
        {children}
      </ToastProvider>
    </SWRConfig>
  );
}

const T0 = Date.UTC(2026, 0, 1);
const pad = (n: number) => String(n).padStart(2, '0');

interface FakeRun {
  id: string; correlation_id: string; tool_name: string; actor_id: string;
  current_state: string; risk_tier: number; ttl_expires_at: string | null; created_at: string; target: string | null;
}
function makeRun(n: number): FakeRun {
  return {
    id: `00000000-0000-4000-8000-0000000000${pad(n)}`,
    correlation_id: `c-${pad(n)}`,
    tool_name: 'create_issue',
    actor_id: `agent-${pad(n)}`,
    current_state: 'pending_approval',
    risk_tier: 1,
    ttl_expires_at: null,
    created_at: new Date(T0 + n * 60_000).toISOString(),
    target: null,
  };
}

let pending: FakeRun[];
const runsCalls: URL[] = [];

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}

// Keyset paging like the gateway: (created_at, id) ascending.
function page(url: URL): Response {
  const limit = Number(url.searchParams.get('limit'));
  const tuple = (r: FakeRun) => `${r.created_at}|${r.id}`;
  const rows = [...pending].sort((a, b) => tuple(a).localeCompare(tuple(b)));
  const cursor = url.searchParams.get('cursor');
  const after = cursor === null ? rows : rows.filter(r => tuple(r) > cursor);
  const slice = after.slice(0, limit);
  return json(200, { runs: slice, next_cursor: after.length > limit ? tuple(slice[slice.length - 1]!) : null });
}

const DETAIL = {
  payload: { title: 'Bug' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
  tool_name: 'create_issue', action_class: 'write', actor_id: 'agent-28', ttl_expires_at: null,
};

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/runs') { runsCalls.push(url); return page(url); }
  if (url.pathname.endsWith('/detail')) return json(200, DETAIL);
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  pending = Array.from({ length: 30 }, (_, i) => makeRun(i + 1));
  runsCalls.length = 0;
  fetchMock.mockClear();
  resetLoadedRuns();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

const shownKeys = () => [...document.querySelectorAll('[data-row-open]')].map(b => b.getAttribute('data-row-open')!);
const rowOf = (key: string) => document.querySelector(`[data-row-open="${key}"]`)?.closest('tr') ?? null;
const page1Calls = () => runsCalls.filter(u => !u.searchParams.has('cursor')).length;
const laterCalls = () => runsCalls.filter(u => u.searchParams.has('cursor')).length;

async function loadTwoPages(user: ReturnType<typeof userEvent.setup>) {
  render(<Page><RunsTable /></Page>);
  await waitFor(() => expect(shownKeys()).toHaveLength(25));
  await user.click(screen.getByRole('button', { name: 'Load more' }));
  await waitFor(() => expect(shownKeys()).toHaveLength(30));
  await leaveTable();
  runsCalls.length = 0;
}

describe('which pages a poll re-reads', () => {
  it('5 s for page 1; every loaded page every 30 s', () => {
    expect(QUEUE_REFRESH_MS).toBe(5_000);
    expect(QUEUE_FULL_REFRESH_MS).toBe(30_000);
  });

  it('pagesToRefresh: page 1, a page whose key moved, and the open run\'s page', () => {
    const pg = (ids: string[]): RunsPage => ({ data: { runs: ids.map(id => ({ correlation_id: id }) as never), next_cursor: null }, serverDate: null, fetchStart: 0, clientReceiveTime: 0 });
    const fn = pagesToRefresh('c-28');
    expect(fn(pg(['c-01']), QUEUE_URL)).toBe(true);
    expect(fn(undefined, `${QUEUE_URL}&cursor=x`)).toBe(true);
    expect(fn(pg(['c-26', 'c-28']), `${QUEUE_URL}&cursor=x`)).toBe(true);
    expect(fn(pg(['c-26', 'c-27']), `${QUEUE_URL}&cursor=x`)).toBe(false);
    expect(pagesToRefresh(null)(pg(['c-26']), `${QUEUE_URL}&cursor=x`)).toBe(false);
  });

  it('Load more fetches only the new page', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(shownKeys()).toHaveLength(25));
    runsCalls.length = 0;
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(shownKeys()).toHaveLength(30));
    expect(page1Calls()).toBe(0);
    expect(laterCalls()).toBe(1);
  });

  it('with no panel open, a poll re-reads page 1 only', async () => {
    const user = userEvent.setup();
    await loadTwoPages(user);
    await pollTick();
    await waitFor(() => expect(page1Calls()).toBe(1));
    expect(laterCalls()).toBe(0);
  });

  it('every sixth poll re-reads every loaded page', async () => {
    const user = userEvent.setup();
    await loadTwoPages(user);
    for (let i = 0; i < 5; i++) await pollTick();
    expect(laterCalls()).toBe(0);
    await pollTick();
    await waitFor(() => expect(laterCalls()).toBe(1));
    expect(page1Calls()).toBe(6);
  });

  it('with a panel open for a page-2 run, every poll re-reads that page too, and the panel hears when the run leaves', async () => {
    const user = userEvent.setup();
    await loadTwoPages(user);
    screen.getByRole('button', { name: 'Open create_issue requested by agent-28' }).focus();
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_issue' });
    runsCalls.length = 0;

    await pollTick();
    await waitFor(() => expect(laterCalls()).toBe(1));
    await pollTick();
    await waitFor(() => expect(laterCalls()).toBe(2));

    // Decided elsewhere: the next 5 s poll (not the 30 s one) notices.
    pending = pending.filter(r => r.correlation_id !== 'c-28');
    await pollTick();
    await waitFor(() => expect(dialog.querySelector('[data-decided-elsewhere]')).not.toBeNull());
    expect(screen.getByRole('dialog', { name: 'create_issue' })).toBe(dialog);
  });

  it('closing the panel re-reads every loaded page', async () => {
    const user = userEvent.setup();
    await loadTwoPages(user);
    screen.getByRole('button', { name: 'Open create_issue requested by agent-03' }).focus();
    await user.keyboard('{Enter}');
    await screen.findByRole('dialog', { name: 'create_issue' });
    runsCalls.length = 0;
    await user.keyboard('{Escape}');
    await waitFor(() => expect(laterCalls()).toBe(1));
    expect(page1Calls()).toBe(1);
  });

  it('when page 1 shrinks, page 2 follows its new cursor: no run skipped or shown twice', async () => {
    const user = userEvent.setup();
    await loadTwoPages(user);
    pending = pending.filter(r => !['c-02', 'c-05', 'c-11'].includes(r.correlation_id));
    await pollTick();
    await waitFor(() => expect(shownKeys()).toEqual(pending.map(r => r.correlation_id)));
    expect(new Set(shownKeys()).size).toBe(27);
  });
});

describe('while the pointer or focus is on the table', () => {
  it('a run that left keeps its place, marked "No longer pending" (not by colour alone), until both leave', async () => {
    const user = userEvent.setup();
    await loadTwoPages(user);
    const focused = screen.getByRole('button', { name: 'Open create_issue requested by agent-04' });
    act(() => focused.focus());

    pending = pending.filter(r => r.correlation_id !== 'c-03');
    await pollTick();
    await waitFor(() => expect(rowOf('c-03')).toHaveAttribute('data-departed'));
    expect(rowOf('c-03')).toHaveTextContent('No longer pending');
    expect(rowOf('c-03')!.getAttribute('aria-label') ?? within(rowOf('c-03')!).getByRole('button').getAttribute('aria-label')).toMatch(/no longer pending/);
    expect(shownKeys()).toHaveLength(30);
    expect(focused).toHaveFocus();
    // Not offered as pending anywhere else.
    expect(loadedRuns().map(r => r.correlation_id)).not.toContain('c-03');

    await leaveTable();
    await waitFor(() => expect(shownKeys()).toEqual(pending.map(r => r.correlation_id)));
    expect(rowOf('c-03')).toBeNull();
  });

  it('new runs are never held: they appear at the end straight away', async () => {
    pending = pending.slice(0, 3);
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(shownKeys()).toHaveLength(3));
    act(() => screen.getByRole('button', { name: 'Open create_issue requested by agent-02' }).focus());
    pending = [...pending.filter(r => r.correlation_id !== 'c-01'), makeRun(40)];
    await pollTick();
    await waitFor(() => expect(shownKeys()).toEqual(['c-01', 'c-02', 'c-03', 'c-40']));
    expect(rowOf('c-01')).toHaveAttribute('data-departed');
    expect(rowOf('c-40')).not.toHaveAttribute('data-departed');
    expect(loadedRuns().map(r => r.correlation_id).sort()).toEqual(['c-02', 'c-03', 'c-40']);
  });

  it('a run pushed past the loaded pages is still pending: it stays, unmarked', async () => {
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(shownKeys()).toHaveLength(25));
    act(() => screen.getByRole('button', { name: 'Open create_issue requested by agent-02' }).focus());
    // An earlier-created run shows up: keyset order puts it first, pushing c-25 onto page 2.
    pending = [{ ...makeRun(0), created_at: new Date(T0 - 60_000).toISOString() }, ...pending];
    await pollTick();
    await waitFor(() => expect(shownKeys()).toContain('c-00'));
    expect(rowOf('c-25')).not.toBeNull();
    expect(rowOf('c-25')).not.toHaveAttribute('data-departed');
    expect(document.querySelectorAll('[data-departed]')).toHaveLength(0);
  });
});
