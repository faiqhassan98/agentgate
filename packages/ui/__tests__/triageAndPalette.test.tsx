import { render, screen, waitFor, within, act, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig } from 'swr';
import { ThemeProvider } from 'next-themes';
import type { ReactNode } from 'react';

let mockPath = '/';
const push = vi.fn((href: string) => { mockPath = href.split('?')[0]!; });
vi.mock('next/navigation', () => ({
  usePathname: () => mockPath,
  useRouter: () => ({ push, replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { RunsTable } from '@/components/queue/RunsTable';
import { HistoryTable } from '@/components/history/HistoryTable';
import { AppChrome } from '@/components/layout/AppChrome';
import { BrandLoaderProvider } from '@/components/brand/BrandLoaderProvider';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { resetLoadedRuns } from '@/lib/loadedRuns';
import { historyUrl } from '@/lib/historyRuns';
import { pollTick, leaveTable } from './helpers/poll';
import { installInputModality, MODALITY_ATTR } from '@/lib/inputModality';

// Round 1: keyboard triage (j/k, Enter, ?) and the command palette.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

// One run of the queue's 5 s poll; History's page 1 poll.
const refreshQueue = pollTick;
let refreshHistory: () => Promise<unknown> = async () => {};
function Refresher() {
  const { mutate } = useSWRConfig();
  refreshHistory = () => mutate(historyUrl('all'));
  return null;
}

/** The app as a signed-in page: palette and shortcuts mounted through AppChrome. */
function App({ children }: { children: ReactNode }) {
  return (
    <ThemeProvider attribute="class" defaultTheme="light">
      <SWRConfig value={SWR_TEST_CONFIG}>
        <BrandLoaderProvider>
          <ToastProvider>
            <Refresher />
            <AppChrome />
            <main>
              <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Page</h1>
              <label>Tool name filter <input type="text" data-testid="filter" /></label>
              {children}
            </main>
          </ToastProvider>
        </BrandLoaderProvider>
      </SWRConfig>
    </ThemeProvider>
  );
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}

const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();
const uuid = (n: number) => `00000000-0000-4000-9000-${String(n).padStart(12, '0')}`;

interface FakeRun {
  id: string; correlation_id: string; tool_name: string; actor_id: string; current_state: string;
  risk_tier: 1 | 2 | 3; ttl_expires_at: string | null; created_at: string; updated_at?: string; target: string | null;
  approved_by?: string | null; decided_by?: string | null; decided_at?: string | null;
}

function run(n: number, over: Partial<FakeRun> = {}): FakeRun {
  return {
    id: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
    correlation_id: uuid(n), tool_name: 'create_pull_request', actor_id: `agent-${n}`,
    current_state: 'pending_approval', risk_tier: 2, ttl_expires_at: iso(5 * 60_000),
    created_at: iso(-60_000 + n * 10), updated_at: iso(-60_000 + n * 10), target: 'acme/widgets', ...over,
  };
}

const CATALOG = {
  catalog_version: 'v1',
  tools: [
    { name: 'create_pull_request', action_class: 'write', risk_tier: 2, schema: { type: 'object', properties: { title: { type: 'string' } } } },
    { name: 'close_issue', action_class: 'destructive', risk_tier: 3, schema: { type: 'object', properties: { number: { type: 'number' } } } },
  ],
};

function escalated(corr: string, reason = 'ESCALATED_WRITE_ACTION') {
  return [
    { seq_no: 2, event_type: 'escalated', actor_id: 'agent', tool_name: 't', payload_redacted: null, metadata: { from: 'proposed', to: 'pending_approval', reason, policy: [] }, created_at: iso(-60_000), action_run_id: corr },
    { seq_no: 1, event_type: 'proposed', actor_id: 'agent', tool_name: 't', payload_redacted: null, metadata: {}, created_at: iso(-60_000), action_run_id: corr },
  ];
}

let queue: FakeRun[];
let history: FakeRun[];
let audit: Record<string, unknown[] | Response>;

const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, CATALOG);
  if (url.pathname === '/api/circuit-breakers') return json(200, { circuit_breakers: [] });
  if (url.pathname === '/api/runs') {
    const state = url.searchParams.get('state') ?? 'pending_approval';
    if (state === 'pending_approval') return json(200, { runs: queue, next_cursor: null });
    return json(200, { runs: history, next_cursor: null });
  }
  if (url.pathname === '/api/audit') {
    const e = audit[url.searchParams.get('correlation_id') ?? ''] ?? [];
    if (e instanceof Response) return e.clone();
    const asc = [...e].reverse();
    return json(200, { events: url.searchParams.get('order') === 'desc' ? e : asc, next_cursor: null });
  }
  const m = /^\/api\/approval\/([^/]{1,64})\/(detail|approve|reject)$/.exec(url.pathname);
  if (m) {
    const r = queue.find(q => q.correlation_id === decodeURIComponent(m[1]!));
    if (m[2] === 'detail' && r) {
      return json(200, {
        payload: r.tool_name === 'close_issue' ? { number: 57 } : { title: 'fix' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
        tool_name: r.tool_name, action_class: r.tool_name === 'close_issue' ? 'destructive' : 'write', actor_id: r.actor_id, ttl_expires_at: r.ttl_expires_at,
      });
    }
    return json(200, { status: 'approved' });
  }
  throw new Error(`unexpected ${url.toString()}`);
});

const posts = () => fetchMock.mock.calls.filter(([, init]) => (init?.method ?? 'GET').toUpperCase() !== 'GET');

beforeEach(() => {
  mockPath = '/';
  push.mockClear();
  resetLoadedRuns();
  queue = [run(1), run(2), run(3)];
  history = [];
  audit = {};
  for (const r of queue) audit[r.correlation_id] = escalated(r.correlation_id);
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

const focusedRow = () => document.activeElement?.getAttribute('data-row-open') ?? null;
const rowIds = () => [...document.querySelectorAll('[data-row-open]')].map(b => b.getAttribute('data-row-open'));
const palette = () => document.querySelector('[data-command-palette]') as HTMLElement | null;
const ctrlK = () => fireEvent.keyDown(document.activeElement ?? document.body, { key: 'k', ctrlKey: true });

async function renderQueue() {
  const utils = render(<App><RunsTable /></App>);
  await waitFor(() => expect(rowIds()).toHaveLength(3));
  return utils;
}

// ---------------------------------------------------------------------------
// Keyboard triage
// ---------------------------------------------------------------------------

describe('keyboard triage', () => {
  it('j / k move through the rows; they stop at the ends', async () => {
    const user = userEvent.setup();
    await renderQueue();
    await user.keyboard('j');
    expect(focusedRow()).toBe(uuid(1));
    await user.keyboard('jj');
    expect(focusedRow()).toBe(uuid(3));
    await user.keyboard('j');
    expect(focusedRow()).toBe(uuid(3));
    await user.keyboard('kkk');
    expect(focusedRow()).toBe(uuid(1));
  });

  it('Enter opens the focused row', async () => {
    const user = userEvent.setup();
    await renderQueue();
    await user.keyboard('jj{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    expect(dialog.textContent).toContain('agent-2');
  });

  it('off while typing in a field: the letters go into the field', async () => {
    const user = userEvent.setup();
    await renderQueue();
    await user.click(screen.getByTestId('filter'));
    await user.keyboard('jk?');
    expect(screen.getByTestId('filter')).toHaveValue('jk?');
    expect(focusedRow()).toBeNull();
    expect(document.querySelector('[data-shortcuts-dialog]')).toBeNull();
  });

  it('off with Ctrl, Cmd or Alt held (those belong to the browser, OS and screen readers)', async () => {
    await renderQueue();
    for (const mod of [{ ctrlKey: true }, { metaKey: true }, { altKey: true }]) {
      const ev = new KeyboardEvent('keydown', { key: 'j', bubbles: true, cancelable: true, ...mod });
      document.body.dispatchEvent(ev);
      expect(ev.defaultPrevented).toBe(false);
      expect(focusedRow()).toBeNull();
    }
  });

  it('off while a dialog is open', async () => {
    const user = userEvent.setup();
    await renderQueue();
    await user.keyboard('j{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    await within(dialog).findByText(/Approving lets/);
    await user.keyboard('jjk');
    expect(focusedRow()).toBeNull();
    expect(dialog.contains(document.activeElement)).toBe(true);
  });

  describe('focus ring mode (lib/inputModality.ts)', () => {
    let uninstall: () => void = () => {};
    beforeEach(() => { uninstall = installInputModality(); });
    afterEach(() => { uninstall(); document.documentElement.removeAttribute(MODALITY_ATTR); });
    const mode = () => document.documentElement.getAttribute(MODALITY_ATTR);

    it('after a mouse click, j / k moving focus to a row switch to keyboard mode, so the row shows its ring', async () => {
      const user = userEvent.setup();
      await renderQueue();
      await user.click(document.body);
      expect(mode()).toBe('pointer');
      await user.keyboard('j');
      expect(focusedRow()).toBe(uuid(1));
      expect(mode()).toBe('keyboard');
      await user.click(document.body);
      expect(mode()).toBe('pointer');
      await user.keyboard('j');
      expect(focusedRow()).toBe(uuid(1)); // the click left focus where it was; j starts again at the first row
      // k from a focused row moves too
      await user.keyboard('j');
      fireEvent.pointerDown(document.body, { pointerType: 'mouse' });
      expect(mode()).toBe('pointer');
      await user.keyboard('k');
      expect(focusedRow()).toBe(uuid(1));
      expect(mode()).toBe('keyboard');
    });

    it("j / k that don't move focus (at either end) leave pointer mode as it is", async () => {
      const user = userEvent.setup();
      await renderQueue();
      await user.keyboard('jjj');
      expect(focusedRow()).toBe(uuid(3));
      fireEvent.pointerDown(document.body, { pointerType: 'mouse' });
      await user.keyboard('j');
      expect(focusedRow()).toBe(uuid(3));
      expect(mode()).toBe('pointer');
      await user.keyboard('kk');
      expect(focusedRow()).toBe(uuid(1));
      fireEvent.pointerDown(document.body, { pointerType: 'mouse' });
      await user.keyboard('k');
      expect(focusedRow()).toBe(uuid(1));
      expect(mode()).toBe('pointer');
    });

    it("j / k typed in a text field don't switch the mode", async () => {
      const user = userEvent.setup();
      await renderQueue();
      await user.click(screen.getByTestId('filter'));
      await user.keyboard('jkjk');
      expect(screen.getByTestId('filter')).toHaveValue('jkjk');
      expect(focusedRow()).toBeNull();
      expect(mode()).toBe('pointer');
    });

    it("j / k inside an open dialog don't switch the mode", async () => {
      const user = userEvent.setup();
      await renderQueue();
      await user.keyboard('j{Enter}');
      const dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
      await within(dialog).findByText(/Approving lets/);
      await user.click(dialog);
      expect(mode()).toBe('pointer');
      await user.keyboard('jjk');
      expect(focusedRow()).toBeNull();
      expect(mode()).toBe('pointer');
    });

    it("Ctrl, Cmd or Alt + j don't switch the mode", async () => {
      await renderQueue();
      fireEvent.pointerDown(document.body, { pointerType: 'mouse' });
      for (const mod of [{ ctrlKey: true }, { metaKey: true }, { altKey: true }]) {
        document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'j', bubbles: true, cancelable: true, ...mod }));
        expect(focusedRow()).toBeNull();
        expect(mode()).toBe('pointer');
      }
    });
  });

  it('no key approves or rejects: every letter, on a row and in the open panel, sends nothing', async () => {
    const user = userEvent.setup();
    await renderQueue();
    const letters = 'abcdefghilmnopqrstuvwxyz'.split('');
    await user.keyboard('j');
    for (const l of letters) fireEvent.keyDown(document.activeElement!, { key: l });
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    await within(dialog).findByText(/Approving lets/);
    for (const l of [...letters, 'A', 'R', 'Y']) fireEvent.keyDown(dialog, { key: l });
    expect(posts()).toEqual([]);
  });

  it('Queue: a live refresh that adds and removes rows keeps the same row selected', async () => {
    const user = userEvent.setup();
    await renderQueue();
    await user.keyboard('jj');
    expect(focusedRow()).toBe(uuid(2));
    // An older run appears (keyset order puts it first) and run 1 leaves.
    queue = [run(9, { created_at: iso(-120_000) }), run(2), run(3)];
    audit[uuid(9)] = escalated(uuid(9));
    await act(async () => { await refreshQueue(); });
    // Focus is on the table: run 1 keeps its place, marked; the new run is added at the end.
    await waitFor(() => expect(rowIds()).toEqual([uuid(1), uuid(2), uuid(3), uuid(9)]));
    expect(document.querySelector(`[data-row-open="${uuid(1)}"]`)!.closest('tr')).toHaveAttribute('data-departed');
    expect(focusedRow()).toBe(uuid(2));
    await user.keyboard('j');
    expect(focusedRow()).toBe(uuid(3));
    // Once focus and pointer leave, the list takes the server's order.
    await leaveTable();
    await waitFor(() => expect(rowIds()).toEqual([uuid(9), uuid(2), uuid(3)]));
  });

  it('History: new decisions on top keep the selected row selected', async () => {
    const user = userEvent.setup();
    mockPath = '/history';
    history = [1, 2, 3].map(n => run(n, { current_state: 'executed', updated_at: iso(-n * 60_000), decided_at: iso(-n * 60_000) }));
    render(<App><HistoryTable /></App>);
    await waitFor(() => expect(rowIds()).toHaveLength(3));
    await user.keyboard('jj');
    const selected = focusedRow();
    history = [run(7, { current_state: 'rejected', updated_at: iso(0) }), run(8, { current_state: 'executed', updated_at: iso(-1) }), ...history];
    await act(async () => { await refreshHistory(); });
    // Focus is on the list: the new decisions wait above it; nothing moves.
    expect(await screen.findByRole('button', { name: 'Show 2 new decisions' })).toBeInTheDocument();
    expect(rowIds()).toHaveLength(3);
    expect(focusedRow()).toBe(selected);
    await user.keyboard('j');
    expect(focusedRow()).toBe(rowIds()[2]);
    // Once focus and pointer leave, they go on top.
    await leaveTable();
    await waitFor(() => expect(rowIds()).toEqual(history.map(r => r.id)));
  });

  it('? shows the shortcuts (none approves or rejects); Esc closes it and focus goes back', async () => {
    const user = userEvent.setup();
    await renderQueue();
    await user.keyboard('j');
    await user.keyboard('?');
    const dialog = await screen.findByRole('dialog', { name: 'Keyboard shortcuts' });
    expect(dialog).toHaveTextContent('j / k');
    expect(dialog).toHaveTextContent('no key does it');
    await user.keyboard('j');
    expect(focusedRow()).toBeNull();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Keyboard shortcuts' })).toBeNull();
    expect(focusedRow()).toBe(uuid(1));
  });
});

// ---------------------------------------------------------------------------
// Command palette
// ---------------------------------------------------------------------------

describe('command palette', () => {
  it('Ctrl+K opens it from a text field; Esc returns focus, text and caret untouched', async () => {
    const user = userEvent.setup();
    await renderQueue();
    const filter = screen.getByTestId('filter') as HTMLInputElement;
    await user.click(filter);
    await user.keyboard('close_issue');
    filter.setSelectionRange(5, 5);
    act(() => { ctrlK(); });
    expect(palette()).not.toBeNull();
    await waitFor(() => expect(within(palette()!).getByRole('combobox')).toHaveFocus());
    expect(filter).toHaveValue('close_issue');
    await user.keyboard('{Escape}');
    expect(palette()).toBeNull();
    expect(filter).toHaveFocus();
    expect(filter).toHaveValue('close_issue');
    expect(filter.selectionStart).toBe(5);
  });

  it('restores the caret even where focusing a field moves it to the end', async () => {
    const user = userEvent.setup();
    await renderQueue();
    const filter = screen.getByTestId('filter') as HTMLInputElement;
    await user.click(filter);
    await user.keyboard('close_issue');
    filter.setSelectionRange(2, 4);
    act(() => { ctrlK(); });
    await waitFor(() => expect(within(palette()!).getByRole('combobox')).toHaveFocus());
    const realFocus = filter.focus.bind(filter);
    filter.focus = (opts?: FocusOptions) => { realFocus(opts); filter.setSelectionRange(filter.value.length, filter.value.length); };
    await user.keyboard('{Escape}');
    expect(filter).toHaveFocus();
    expect([filter.selectionStart, filter.selectionEnd]).toEqual([2, 4]);
  });

  it('opens over the decision panel: the confirm text and focus survive, and Esc closes only the palette', async () => {
    queue = [run(1, { tool_name: 'close_issue', risk_tier: 3 })];
    audit[uuid(1)] = escalated(uuid(1), 'ESCALATED_DESTRUCTIVE_ACTION');
    const user = userEvent.setup();
    render(<App><RunsTable /></App>);
    await user.click(await screen.findByRole('button', { name: 'Open close_issue requested by agent-1' }));
    const panel = await screen.findByRole('dialog', { name: 'close_issue' });
    const confirm = await within(panel).findByLabelText(/type the tool name/i) as HTMLInputElement;
    await user.click(confirm);
    await user.keyboard('close_is');
    confirm.setSelectionRange(3, 3);

    act(() => { ctrlK(); });
    expect(palette()).not.toBeNull();
    await waitFor(() => expect(within(palette()!).getByRole('combobox')).toHaveFocus());
    // Tab stays inside the palette; the panel underneath doesn't take focus back.
    await user.keyboard('{Tab}{Tab}');
    expect(palette()!.contains(document.activeElement)).toBe(true);

    await user.keyboard('{Escape}');
    expect(palette()).toBeNull();
    expect(screen.getByRole('dialog', { name: 'close_issue' })).toBeInTheDocument();
    expect(confirm).toHaveFocus();
    expect(confirm).toHaveValue('close_is');
    expect(confirm.selectionStart).toBe(3);
    expect(within(panel).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(posts()).toEqual([]);
  });

  it('lists pages and themes; nothing in it approves or rejects', async () => {
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    const box = within(palette()!).getByRole('combobox');
    const labels = () => within(palette()!).queryAllByRole('option').map(o => o.textContent ?? '');
    expect(labels().join('|')).toMatch(/Queue.*History.*Audit log.*System health.*Light theme.*Dark theme/);
    for (const q of ['approve', 'reject', 'decide', 'a', 're']) {
      await user.clear(box);
      await user.type(box, q);
      expect(labels().filter(l => /approve|reject/i.test(l))).toEqual([]);
    }
  });

  it('navigates with the keyboard (and shows the page loader)', async () => {
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'system');
    await user.keyboard('{Enter}');
    expect(push).toHaveBeenCalledWith('/system');
    expect(palette()).toBeNull();
    expect(document.querySelector('[data-brand-loader]')?.getAttribute('data-brand-loader')).toBe('visible');
  });

  it('switches theme', async () => {
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'dark');
    await user.keyboard('{Enter}');
    await waitFor(() => expect(document.documentElement).toHaveClass('dark'));
  });

  it('finds a run loaded in this tab and opens its panel', async () => {
    queue = [run(1), run(2, { tool_name: 'close_issue', actor_id: 'triage-bot' }), run(3)];
    for (const r of queue) audit[r.correlation_id] = escalated(r.correlation_id);
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'triage');
    const option = within(palette()!).getByRole('option', { name: /close_issue · triage-bot/ });
    expect(option).toHaveAttribute('aria-selected', 'true');
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('dialog', { name: 'close_issue' })).toBeInTheDocument();
    expect(push).not.toHaveBeenCalled();
  });

  it('leaving Queue drops its rows: no stale "pending approval · Queue" afterwards', async () => {
    queue = [run(1), run(2, { tool_name: 'close_issue', actor_id: 'triage-bot' }), run(3)];
    for (const r of queue) audit[r.correlation_id] = escalated(r.correlation_id);
    const user = userEvent.setup();
    const { rerender } = render(<App><RunsTable /></App>);
    await waitFor(() => expect(rowIds()).toHaveLength(3));
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'triage');
    expect(within(palette()!).getByRole('option', { name: /close_issue · triage-bot/ })).toHaveTextContent(/pending approval.*Queue/i);
    await user.keyboard('{Escape}');

    // Navigate away: the Queue table unmounts.
    mockPath = '/system';
    rerender(<App><div /></App>);
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'triage');
    expect(within(palette()!).queryByRole('option', { name: /close_issue · triage-bot/ })).toBeNull();
    expect(palette()!.textContent).not.toMatch(/pending approval/i);
  });

  it('a run decided since Queue loaded shows its History state, not pending', async () => {
    // Queue loaded run 2 earlier; then History loaded it as rejected.
    queue = [run(1), run(2, { tool_name: 'close_issue', actor_id: 'triage-bot' })];
    for (const r of queue) audit[r.correlation_id] = escalated(r.correlation_id);
    history = [run(2, { tool_name: 'close_issue', actor_id: 'triage-bot', current_state: 'rejected', updated_at: iso(0) })];
    const user = userEvent.setup();
    mockPath = '/history';
    render(<App><RunsTable /><HistoryTable /></App>);
    await waitFor(() => expect(rowIds()).toHaveLength(3));
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'triage');
    const options = within(palette()!).getAllByRole('option', { name: /close_issue · triage-bot/ });
    expect(options).toHaveLength(1);
    expect(options[0]).toHaveTextContent(/rejected.*History/i);
    expect(options[0]).not.toHaveTextContent(/pending/i);
  });

  it('a pasted run ID is looked up read-only; the status is the latest state change, not a view or an export', async () => {
    const id = uuid(42);
    audit[id] = [
      { seq_no: 9, event_type: 'evidence_exported', actor_id: 'approver-1', tool_name: 'close_issue', payload_redacted: null, metadata: { bundle_kind: 'single_run' }, created_at: iso(-1000) },
      { seq_no: 8, event_type: 'detail_viewed', actor_id: 'approver-1', tool_name: 'close_issue', payload_redacted: null, metadata: {}, created_at: iso(-2000) },
      { seq_no: 7, event_type: 'rejected', actor_id: 'approver-1', tool_name: 'close_issue', payload_redacted: null, metadata: { from: 'pending_approval', to: 'rejected', reason: 'REJECTED_BY_APPROVER' }, created_at: iso(-3000) },
      ...escalated(id),
    ];
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.click(within(palette()!).getByRole('combobox'));
    await user.paste(id);
    const option = await within(palette()!).findByRole('option', { name: /close_issue: open in audit log/ });
    expect(option).toHaveTextContent('Latest state: rejected');
    expect(option).not.toHaveTextContent(/viewed|exported/i);
    const lookups = fetchMock.mock.calls.map(([u]) => new URL(String(u), 'http://localhost')).filter(u => u.pathname === '/api/audit' && u.searchParams.get('correlation_id') === id);
    expect(lookups.at(-1)!.searchParams.get('order')).toBe('desc');
    await user.keyboard('{Enter}');
    expect(push).toHaveBeenCalledWith(`/audit?correlation_id=${id}`);
    expect(posts()).toEqual([]);
  });

  it('a run ID with no events: "No run with this ID"', async () => {
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.click(within(palette()!).getByRole('combobox'));
    await user.paste(uuid(77));
    await waitFor(() => expect(palette()!.querySelector('[data-palette-status]')).toHaveTextContent('No run with this ID.'));
  });

  it('gateway unreachable during a lookup says so', async () => {
    audit[uuid(78)] = json(502, { error: 'GATEWAY_UNREACHABLE' });
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.click(within(palette()!).getByRole('combobox'));
    await user.paste(uuid(78));
    await waitFor(() => expect(palette()!.querySelector('[data-palette-status]')).toHaveTextContent(/Can’t reach the gateway/));
  });

  it('text that matches nothing explains what search covers', async () => {
    const user = userEvent.setup();
    await renderQueue();
    act(() => { ctrlK(); });
    await user.type(within(palette()!).getByRole('combobox'), 'zzzz-no-such');
    expect(palette()!.querySelector('[data-palette-status]')).toHaveTextContent(/Only runs loaded in Queue or History in this tab/);
  });

  it('Cmd+K on a non-Apple platform and Ctrl+Shift+K do nothing', async () => {
    await renderQueue();
    fireEvent.keyDown(document.body, { key: 'k', metaKey: true });
    fireEvent.keyDown(document.body, { key: 'K', ctrlKey: true, shiftKey: true });
    expect(palette()).toBeNull();
  });

  it('the sidebar button opens it too', async () => {
    const user = userEvent.setup();
    await renderQueue();
    const aside = screen.getByRole('complementary', { name: 'Sidebar' });
    await user.click(within(aside).getByRole('button', { name: /Command palette/ }));
    expect(palette()).not.toBeNull();
  });

  it('not on the login page', async () => {
    mockPath = '/login';
    render(<App><div /></App>);
    act(() => { ctrlK(); });
    expect(palette()).toBeNull();
  });
});
