import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { RunsTable } from '@/components/queue/RunsTable';
import { HistoryTable } from '@/components/history/HistoryTable';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { historyUrl } from '@/lib/historyRuns';
import { pollTick, queueFullRefresh, leaveTable } from './helpers/poll';

// "Load more" on Queue and History: pages append, refreshes keep the list
// whole (no gap, no duplicate), failures keep the rows and offer Retry.
// The fake /api/runs pages with a keyset cursor the way the gateway does.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

// History's page 1 poll (the same request its 5 s refreshInterval makes).
let pollHistoryHead: () => Promise<unknown> = async () => {};
function Refreshers() {
  const { mutate } = useSWRConfig();
  pollHistoryHead = () => mutate(historyUrl('all'));
  return null;
}

function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <Refreshers />
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Page</h1>
        {children}
      </ToastProvider>
    </SWRConfig>
  );
}

const T0 = Date.UTC(2026, 0, 1);
const pad = (n: number) => String(n).padStart(2, '0');

interface FakeRun {
  id: string; correlation_id: string; tool_name: string; actor_id: string;
  current_state: string; risk_tier: number; ttl_expires_at: string | null;
  created_at: string; updated_at: string; approved_by: string | null;
}

function makeRun(n: number, state: string): FakeRun {
  return {
    id: `00000000-0000-4000-8000-0000000000${pad(n)}`,
    correlation_id: `c-${pad(n)}`,
    tool_name: 'create_issue',
    actor_id: `agent-${pad(n)}`,
    current_state: state,
    risk_tier: 1,
    ttl_expires_at: null,
    created_at: new Date(T0 + n * 60_000).toISOString(),
    // History is newest decision first: run 01 has the latest updated_at.
    updated_at: new Date(T0 + (100 - n) * 60_000).toISOString(),
    approved_by: null,
  };
}

let pending: FakeRun[];
let decided: FakeRun[];
/** Return a different response for a request (e.g. fail page 2). */
let override: ((url: URL) => Response | undefined) | undefined;
/** The Date header for a request, for the per-page TTL test. */
let dateFor: (url: URL) => Date;

function json(status: number, body: unknown, date: Date = new Date()): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', date: date.toUTCString() },
  });
}

// Keyset paging like packages/gateway/src/routes/runs.ts:
// queue (created_at, id) ascending, history (updated_at, id) descending.
function page(url: URL): Response {
  const limit = Number(url.searchParams.get('limit'));
  const history = url.searchParams.get('sort') === 'updated_at_desc';
  const col = history ? 'updated_at' : 'created_at';
  const tuple = (r: FakeRun) => `${r[col]}|${r.id}`;
  const rows = [...(history ? decided : pending)].sort((a, b) =>
    history ? tuple(b).localeCompare(tuple(a)) : tuple(a).localeCompare(tuple(b)));
  const cursor = url.searchParams.get('cursor');
  const after = cursor === null ? rows : rows.filter(r => history ? tuple(r) < cursor : tuple(r) > cursor);
  const slice = after.slice(0, limit);
  const next = after.length > limit ? tuple(slice[slice.length - 1]) : null;
  return json(200, { runs: slice, next_cursor: next }, dateFor(url));
}

const DETAIL = {
  payload: { title: 'Bug' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
  tool_name: 'create_issue', action_class: 'write', actor_id: 'agent-28', ttl_expires_at: null,
};

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  const o = override?.(url);
  if (o) return o;
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/runs') return page(url);
  if (url.pathname.endsWith('/detail')) return json(200, DETAIL);
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  pending = Array.from({ length: 30 }, (_, i) => makeRun(i + 1, 'pending_approval'));
  decided = Array.from({ length: 30 }, (_, i) => makeRun(i + 1, 'executed'));
  override = undefined;
  dateFor = () => new Date();
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

/** Row keys in display order, from the keyboard open buttons. */
function shownKeys(): string[] {
  return [...document.querySelectorAll('[data-row-open]')].map(b => b.getAttribute('data-row-open')!);
}
const queueKeys = (runs: FakeRun[]) => runs.map(r => r.correlation_id);
const historyKeys = (runs: FakeRun[]) => runs.map(r => r.id);

async function loadTwoQueuePages(user: ReturnType<typeof userEvent.setup>) {
  render(<Page><RunsTable /></Page>);
  await waitFor(() => expect(shownKeys()).toHaveLength(25));
  await user.click(screen.getByRole('button', { name: 'Load more' }));
  await waitFor(() => expect(shownKeys()).toHaveLength(30));
}

describe('C1: Load more keeps its width when it says "Loading…"', () => {
  it.each(['RunsTable', 'HistoryTable', 'AuditTable'])('%s', (name) => {
    const dir = name === 'RunsTable' ? 'queue' : name === 'HistoryTable' ? 'history' : 'audit';
    const src = readFileSync(join(__dirname, `../components/${dir}/${name}.tsx`), 'utf8');
    expect(src).toMatch(/busy=\{loadMore\.busy\} className="min-w-28" data-load-more>/);
  });
});

describe('Queue "Load more"', () => {
  it('keeps both pages on screen, in order', async () => {
    const user = userEvent.setup();
    await loadTwoQueuePages(user);
    expect(shownKeys()).toEqual(queueKeys(pending));
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
  });

  it.each([
    // Page 1 refreshes every 5 s; page 2 shifts because its cursor moved.
    ['page 1', 3, pollTick],
    // Page 2's own key doesn't move: the 30 s full refresh catches it.
    ['page 2', 28, queueFullRefresh],
  ])('a run decided on %s disappears after refresh, with no gap or duplicate', async (_label, n, refresh) => {
    const user = userEvent.setup();
    await loadTwoQueuePages(user);
    const gone = `c-${pad(n)}`;

    pending = pending.filter(r => r.correlation_id !== gone);
    await refresh();

    // Focus is still on the table (Load more): the run stays in place, marked.
    const row = () => document.querySelector(`[data-row-open="${gone}"]`)?.closest('tr');
    await waitFor(() => expect(row()).toHaveAttribute('data-departed'));
    expect(row()).toHaveTextContent('No longer pending');
    expect(shownKeys()).toHaveLength(30);

    await leaveTable();
    await waitFor(() => expect(shownKeys()).toHaveLength(29));
    expect(shownKeys()).toEqual(queueKeys(pending));
    expect(new Set(shownKeys()).size).toBe(29);
  });

  it('a failed "Load more" keeps the rows and offers Retry, which loads the page', async () => {
    const user = userEvent.setup();
    override = (url) => url.searchParams.has('cursor') ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : undefined;
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(shownKeys()).toHaveLength(25));

    await user.click(screen.getByRole('button', { name: 'Load more' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Couldn’t load more actions.');
    expect(shownKeys()).toEqual(queueKeys(pending.slice(0, 25)));
    expect(screen.queryByText('Queue is clear')).not.toBeInTheDocument();

    override = undefined;
    await user.click(within(alert).getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(shownKeys()).toHaveLength(30));
    expect(shownKeys()).toEqual(queueKeys(pending));
  });

  it("times each row's TTL from the page it came from", async () => {
    const user = userEvent.setup();
    const now = Date.now();
    // Page 2's server clock reads 60s later than page 1's. Both rows expire
    // 2 minutes after their own page's server time.
    dateFor = (url) => new Date(url.searchParams.has('cursor') ? now + 60_000 : now);
    pending[0] = { ...pending[0], ttl_expires_at: new Date(now + 120_000).toISOString() };
    pending[29] = { ...pending[29], ttl_expires_at: new Date(now + 60_000 + 120_000).toISOString() };

    await loadTwoQueuePages(user);
    const ttl = (key: string) => document.querySelector(`[data-row-open="${key}"]`)!.closest('tr')!.textContent!;
    // About 2m left on both. With page 1's clock, the page-2 row would show about 3m.
    await waitFor(() => expect(ttl('c-01')).toMatch(/(?<!\d)(1m 5\ds|2m 0\ds)/));
    await waitFor(() => expect(ttl('c-30')).toMatch(/(?<!\d)(1m 5\ds|2m 0\ds)/));
    expect(ttl('c-30')).not.toMatch(/(?<!\d)(2m [1-5]\ds|3m )/);
  });

  it('Enter opens a page-2 row; Escape returns focus to that row', async () => {
    const user = userEvent.setup();
    await loadTwoQueuePages(user);
    const open = screen.getByRole('button', { name: 'Open create_issue requested by agent-28' });

    open.focus();
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_issue' });
    await waitFor(() => expect(dialog).toHaveFocus());

    await user.keyboard('{Escape}');
    await waitFor(() => expect(open).toHaveFocus());
  });
});

describe('History "Load more"', () => {
  async function loadTwoHistoryPages(user: ReturnType<typeof userEvent.setup>) {
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shownKeys()).toHaveLength(25));
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    await waitFor(() => expect(shownKeys()).toHaveLength(30));
  }

  it('keeps both pages on screen, newest decision first', async () => {
    const user = userEvent.setup();
    await loadTwoHistoryPages(user);
    expect(shownKeys()).toEqual(historyKeys(decided));
  });

  it('a run updated after loading keeps its place (rows never reorder), takes the new data, and is shown once', async () => {
    const user = userEvent.setup();
    await loadTwoHistoryPages(user);
    const before = shownKeys();

    // Run 28 (page 2) is updated: it now has the newest updated_at and a new state.
    decided = decided.map(r => r.actor_id === 'agent-28'
      ? { ...r, current_state: 'failed', updated_at: new Date(T0 + 1000 * 60_000).toISOString() } : r);
    await pollHistoryHead();

    const row = () => document.querySelector(`[data-row-open="${decided[27].id}"]`)!.closest('tr')!;
    await waitFor(() => expect(row()).toHaveTextContent(/failed/i));
    expect(shownKeys()).toEqual(before);
    expect(new Set(shownKeys()).size).toBe(30);
  });

  it('a failed "Load more" keeps the rows and offers Retry, which loads the page', async () => {
    const user = userEvent.setup();
    override = (url) => url.searchParams.has('cursor') ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : undefined;
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shownKeys()).toHaveLength(25));

    await user.click(screen.getByRole('button', { name: 'Load more' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Couldn’t load more decisions.');
    expect(shownKeys()).toHaveLength(25);
    expect(screen.queryByText('No decisions yet')).not.toBeInTheDocument();

    override = undefined;
    await user.click(within(alert).getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(shownKeys()).toHaveLength(30));
    expect(shownKeys()).toEqual(historyKeys(decided));
  });
});
