import { render, screen, waitFor, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig } from 'swr';
import { unstable_serialize } from 'swr/infinite';
import type { ReactNode } from 'react';
import { RunsTable, queueKey } from '@/components/queue/RunsTable';
import { HistoryTable } from '@/components/history/HistoryTable';
import { ActionDetailPanel } from '@/components/queue/ActionDetailPanel';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

let refreshQueue: () => Promise<unknown> = async () => {};
function Refresher() {
  const { mutate } = useSWRConfig();
  // The queue is a useSWRInfinite list; this is its cache key.
  refreshQueue = () => mutate(unstable_serialize(queueKey));
  return null;
}

function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <Refresher />
      <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Pending approvals</h1>
      {children}
    </SWRConfig>
  );
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', date: new Date().toUTCString() },
  });
}

const RUN = {
  id: '00000000-0000-4000-8000-000000000001',
  correlation_id: '00000000-0000-4000-8000-000000000002',
  tool_name: 'create_issue',
  actor_id: 'agent-001',
  current_state: 'pending_approval',
  risk_tier: 2,
  ttl_expires_at: null,
  created_at: '2026-01-01T00:00:00.000Z',
  updated_at: '2026-01-01T00:01:00.000Z',
  approved_by: null,
};

const DETAIL = {
  payload: { title: 'Bug' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
  tool_name: 'create_issue', action_class: 'write', actor_id: 'agent-001', ttl_expires_at: null,
};

type Handler = (url: URL, init?: RequestInit) => Response | Promise<Response>;
let handler: Handler;
const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
  handler(new URL(String(input), 'http://localhost'), init));

let runs: unknown[];
function baseHandler(url: URL): Response {
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/runs') return json(200, { runs, next_cursor: null });
  if (url.pathname.endsWith('/detail')) return json(200, DETAIL);
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  throw new Error(`unexpected ${url.toString()}`);
}

beforeEach(() => {
  runs = [RUN];
  handler = baseHandler;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

describe('Queue rows by keyboard', () => {
  it('Enter on the row button opens the panel; Escape closes it and focus returns to that button', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const open = await screen.findByRole('button', { name: 'Open create_issue requested by agent-001' });

    open.focus();
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_issue' });
    await waitFor(() => expect(dialog).toHaveFocus());

    await user.keyboard('{Escape}');
    await waitFor(() => expect(open).toHaveFocus());
  });

  it('if the row has gone (queue refresh) when the panel closes, focus moves to the page heading', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const open = await screen.findByRole('button', { name: /Open create_issue/ });
    open.focus();
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_issue' });
    await waitFor(() => expect(dialog).toHaveFocus());

    runs = [];
    await act(async () => { await refreshQueue(); });
    await waitFor(() => expect(screen.queryByRole('button', { name: /Open create_issue/ })).not.toBeInTheDocument());

    await user.keyboard('{Escape}');
    await waitFor(() => expect(document.getElementById(PAGE_HEADING_ID)).toHaveFocus());
  });

  it('a mouse click on the row still opens the panel', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    await user.click(await screen.findByText('agent-001'));
    expect(await screen.findByRole('dialog', { name: 'create_issue' })).toBeInTheDocument();
  });
});

describe('History rows by keyboard', () => {
  it('Enter on the row button opens the panel; Escape closes it and focus returns to that button', async () => {
    runs = [{ ...RUN, current_state: 'executed' }];
    const user = userEvent.setup();
    render(<Page><HistoryTable /></Page>);
    const open = await screen.findByRole('button', { name: 'Open create_issue decision for agent-001' });

    open.focus();
    await user.keyboard('{Enter}');
    const dialog = await screen.findByRole('dialog', { name: 'create_issue' });
    await waitFor(() => expect(dialog).toHaveFocus());

    await user.keyboard('{Escape}');
    await waitFor(() => expect(open).toHaveFocus());
  });
});

// ---------------------------------------------------------------------------
// ActionDetailPanel: in-flight lock and success toasts
// ---------------------------------------------------------------------------

function deferred() {
  let resolve!: (r: Response) => void;
  const promise = new Promise<Response>(r => { resolve = r; });
  return { promise, resolve };
}

function renderPanel(onClose: () => void) {
  return render(
    <ToastProvider>
      <ActionDetailPanel
        run={{ id: RUN.id, correlation_id: RUN.correlation_id, tool_name: 'create_issue', actor_id: 'agent-001', risk_tier: 2, ttl_expires_at: null }}
        isOpen
        onClose={onClose}
      />
    </ToastProvider>,
  );
}

describe('ActionDetailPanel while a decision is in flight', () => {
  it.each([
    ['approve', 'Approve', 'Approved successfully.'],
    ['reject', 'Reject', 'Rejected.'],
  ])('%s: Escape, backdrop and close do nothing until the request finishes', async (action, button, doneText) => {
    const pending = deferred();
    handler = (url, init) => {
      if (url.pathname.endsWith(`/${action}`) && init?.method === 'POST') return pending.promise;
      return baseHandler(url);
    };
    const user = userEvent.setup();
    const onClose = vi.fn();
    const { container } = renderPanel(onClose);

    await user.click(await screen.findByRole('button', { name: button }));
    await screen.findByRole('button', { name: action === 'approve' ? /Approving/ : /Rejecting/ });

    await user.keyboard('{Escape}');
    await user.click(container.querySelector('[data-panel-backdrop]')!);
    await user.click(screen.getByRole('button', { name: 'Close panel' }));
    expect(onClose).not.toHaveBeenCalled();

    await act(async () => { pending.resolve(json(200, {})); });
    await screen.findByText(doneText);
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe('ActionDetailPanel success toasts', () => {
  it('a write action keeps the primary Approve, not the danger one', async () => {
    renderPanel(() => {});
    const approve = await screen.findByRole('button', { name: 'Approve' });
    expect(approve).toHaveAttribute('data-variant', 'primary');
    expect(approve.querySelector('svg[data-icon="warning"]')).toBeNull();
  });

  it('final approve → toast', async () => {
    handler = (url, init) => (init?.method === 'POST' ? json(200, {}) : baseHandler(url));
    const user = userEvent.setup();
    renderPanel(() => {});
    await user.click(await screen.findByRole('button', { name: 'Approve' }));
    expect(await screen.findByText('Approved create_issue')).toBeInTheDocument();
  });

  it('reject → toast', async () => {
    handler = (url, init) => (init?.method === 'POST' ? json(200, {}) : baseHandler(url));
    const user = userEvent.setup();
    renderPanel(() => {});
    await user.click(await screen.findByRole('button', { name: 'Reject' }));
    expect(await screen.findByText('Rejected create_issue')).toBeInTheDocument();
  });

  it('a 202 quorum vote → no toast; the vote count stays inline', async () => {
    handler = (url, init) => (init?.method === 'POST'
      ? json(202, { votes_so_far: 1, quorum_threshold: 2 })
      : baseHandler(url));
    const user = userEvent.setup();
    renderPanel(() => {});
    await user.click(await screen.findByRole('button', { name: 'Approve' }));
    expect(await screen.findByText(/Your vote recorded \(1\/2\)/)).toBeInTheDocument();
    expect(screen.queryByText('Approved create_issue')).not.toBeInTheDocument();
  });
});
