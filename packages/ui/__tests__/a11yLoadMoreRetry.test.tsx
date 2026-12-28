import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { RunsTable } from '@/components/queue/RunsTable';
import { HistoryTable } from '@/components/history/HistoryTable';
import { AuditTable } from '@/components/audit/AuditTable';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Accessibility round, A1, A7 and addition 3:
//  - Load more keeps keyboard focus while loading (aria-disabled, not disabled),
//    ignores repeat presses, then moves focus to the first new row and says how
//    many arrived. A failure moves focus to Retry.
//  - A changed History filter is announced once its first page arrives.
//  - After a successful Retry, focus moves into the reloaded content, never the body.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Page</h1>
        <main id="main" tabIndex={-1}>{children}</main>
      </ToastProvider>
    </SWRConfig>
  );
}
function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}

const T0 = Date.UTC(2026, 0, 1);
const pad = (n: number) => String(n).padStart(2, '0');
const makeRun = (n: number, state: string) => ({
  id: `00000000-0000-4000-8000-0000000000${pad(n)}`, correlation_id: `c-${pad(n)}`, tool_name: 'create_issue',
  actor_id: `agent-${pad(n)}`, current_state: state, risk_tier: 1, ttl_expires_at: null,
  created_at: new Date(T0 + n * 60_000).toISOString(), updated_at: new Date(T0 + (100 - n) * 60_000).toISOString(), approved_by: null,
});
const auditEvent = (seq: number) => ({
  seq_no: seq, event_type: 'proposed', actor_id: 'agent-01', tool_name: 'create_issue', correlation_id: `c-${seq}`,
  payload_redacted: null, metadata: {}, created_at: new Date(T0 + seq * 1000).toISOString(), event_hash: 'a'.repeat(64), payload_hash: null,
});

let pending: ReturnType<typeof makeRun>[];
let decided: ReturnType<typeof makeRun>[];
let events: ReturnType<typeof auditEvent>[];
/** Return a different response for a request (fail it, or hold it). */
let override: ((url: URL) => Response | Promise<Response> | undefined) | undefined;

function runsPage(url: URL): Response {
  const limit = Number(url.searchParams.get('limit'));
  const history = url.searchParams.get('sort') === 'updated_at_desc';
  const rows = history ? decided : pending;
  const start = Number(url.searchParams.get('cursor') ?? 0);
  const slice = rows.slice(start, start + limit);
  return json(200, { runs: slice, next_cursor: start + limit < rows.length ? String(start + limit) : null });
}
function auditPage(url: URL): Response {
  const start = Number(url.searchParams.get('cursor') ?? 0);
  const limit = 50;
  return json(200, { events: events.slice(start, start + limit), next_cursor: start + limit < events.length ? String(start + limit) : null });
}

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  const o = override?.(url);
  if (o) return o;
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/runs') return runsPage(url);
  if (url.pathname === '/api/audit') return auditPage(url);
  throw new Error(`unexpected ${url.toString()}`);
});
const pageRequests = (path: string) => fetchMock.mock.calls.filter(([u]) => {
  const url = new URL(String(u), 'http://localhost');
  return url.pathname === path && url.searchParams.has('cursor');
});

beforeEach(() => {
  pending = Array.from({ length: 30 }, (_, i) => makeRun(i + 1, 'pending_approval'));
  decided = Array.from({ length: 30 }, (_, i) => makeRun(i + 1, 'executed'));
  events = Array.from({ length: 60 }, (_, i) => auditEvent(60 - i));
  override = undefined;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

const openers = () => [...document.querySelectorAll<HTMLElement>('[data-row-open]')];
const toggles = () => [...document.querySelectorAll<HTMLElement>('tr[data-seq] button[aria-expanded]')];
const status = () => document.querySelector('[data-load-more-status]')!;

/** Hold the next-page request until release(). */
function holdNextPage(path: string) {
  let release!: () => void;
  const gate = new Promise<void>(r => { release = r; });
  override = (url) => url.pathname === path && url.searchParams.has('cursor')
    ? gate.then(() => (path === '/api/audit' ? auditPage(url) : runsPage(url))) : undefined;
  return () => act(async () => { release(); await gate; });
}

describe.each([
  ['Queue', () => <RunsTable />, '/api/runs', openers, 25, 30, '5 more actions loaded, 30 shown.'],
  ['History', () => <HistoryTable />, '/api/runs', openers, 25, 30, '5 more decisions loaded, 30 shown.'],
  ['Audit', () => <AuditTable filters={{}} />, '/api/audit', toggles, 50, 60, '10 more events loaded, 60 shown.'],
] as const)('%s "Load more"', (_name, ui, path, rows, first, all, said) => {
  it('keeps focus while loading (aria-disabled, not disabled); repeated presses ask for one page', async () => {
    render(<Page>{ui()}</Page>);
    await waitFor(() => expect(rows()).toHaveLength(first));
    const release = holdNextPage(path);
    const button = screen.getByRole('button', { name: 'Load more' });
    button.focus();
    const user = userEvent.setup();
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('button', { name: 'Loading…' })).toBe(button);
    await user.keyboard('{Enter}{Enter}');
    await user.dblClick(button);
    expect(button).toHaveFocus();
    expect(button).not.toBeDisabled();
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(pageRequests(path)).toHaveLength(1);
    await release();
    await waitFor(() => expect(rows()).toHaveLength(all));
    expect(pageRequests(path)).toHaveLength(1);
  });

  it('two presses before React re-renders ask for one page (handler guard)', async () => {
    render(<Page>{ui()}</Page>);
    await waitFor(() => expect(rows()).toHaveLength(first));
    const release = holdNextPage(path);
    const button = screen.getByRole('button', { name: 'Load more' });
    act(() => { button.click(); button.click(); });
    await release();
    await waitFor(() => expect(rows()).toHaveLength(all));
    expect(pageRequests(path)).toHaveLength(1);
  });

  it('then focus moves to the first new row, and the count is announced in a region that was already there', async () => {
    render(<Page>{ui()}</Page>);
    await waitFor(() => expect(rows()).toHaveLength(first));
    const region = status();
    expect(region).toHaveAttribute('role', 'status');
    expect(region).toBeEmptyDOMElement();
    screen.getByRole('button', { name: 'Load more' }).focus();
    await userEvent.setup().keyboard('{Enter}');
    await waitFor(() => expect(rows()).toHaveLength(all));
    await waitFor(() => expect(rows()[first]).toHaveFocus());
    expect(status()).toBe(region);
    expect(region).toHaveTextContent(said);
  });

  it('a failure moves focus to Retry; a successful Retry then focuses the first new row', async () => {
    override = (url) => url.pathname === path && url.searchParams.has('cursor') ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : undefined;
    render(<Page>{ui()}</Page>);
    await waitFor(() => expect(rows()).toHaveLength(first));
    screen.getByRole('button', { name: 'Load more' }).focus();
    const user = userEvent.setup();
    await user.keyboard('{Enter}');
    const alert = await screen.findByRole('alert');
    const retry = within(alert).getByRole('button', { name: 'Retry' });
    await waitFor(() => expect(retry).toHaveFocus());

    override = undefined;
    await user.keyboard('{Enter}');
    await waitFor(() => expect(rows()).toHaveLength(all));
    await waitFor(() => expect(rows()[first]).toHaveFocus());
    expect(document.activeElement).not.toBe(document.body);
  });
});

describe('Retry after a failed first load moves focus into the reloaded content', () => {
  it.each([
    ['Queue', () => <RunsTable />, '/api/runs', openers],
    ['History', () => <HistoryTable />, '/api/runs', openers],
    ['Audit', () => <AuditTable filters={{}} />, '/api/audit', toggles],
  ] as const)('%s: the first row', async (_name, ui, path, rows) => {
    let fail = true;
    override = (url) => fail && url.pathname === path ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : undefined;
    render(<Page>{ui()}</Page>);
    const retry = await screen.findByRole('button', { name: 'Retry' });
    retry.focus();
    fail = false;
    await userEvent.setup().keyboard('{Enter}');
    await waitFor(() => expect(rows().length).toBeGreaterThan(0));
    await waitFor(() => expect(rows()[0]).toHaveFocus());
  });

  it('when nothing else fits, focus goes to <main>, not the body', async () => {
    // The catalog fails; its Retry succeeds while the queue is empty.
    pending = [];
    let fail = true;
    override = (url) => fail && url.pathname === '/api/catalog' ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : undefined;
    render(<Page><RunsTable /></Page>);
    const retry = await screen.findByRole('button', { name: 'Retry' });
    await screen.findByText('Queue is clear');
    retry.focus();
    fail = false;
    await userEvent.setup().keyboard('{Enter}');
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    await waitFor(() => expect(document.getElementById('main')).toHaveFocus());
  });
});

describe('History outcome filter', () => {
  it('a new filter is announced once its first page arrives; background refreshes are not', async () => {
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(openers()).toHaveLength(25));
    expect(status()).toBeEmptyDOMElement();
    decided = decided.slice(0, 3).map(r => ({ ...r, current_state: 'rejected' }));
    await userEvent.setup().click(screen.getByRole('radio', { name: 'Rejected' }));
    await waitFor(() => expect(status()).toHaveTextContent('Rejected: 3 decisions shown.'));
  });
});
