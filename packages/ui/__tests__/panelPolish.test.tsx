import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, waitFor, within, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn() }) }));

import { ActionDetailPanel, AUTO_CLOSE_MS } from '@/components/queue/ActionDetailPanel';
import { RunsTable } from '@/components/queue/RunsTable';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Step 2 polish: success state + auto-close, loading skeleton, footer confirm.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', date: new Date().toUTCString() },
  });
}

function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>(r => { resolve = r; });
  return { promise, resolve };
}

const CATALOG = {
  catalog_version: 'v1',
  tools: [
    { name: 'create_pull_request', action_class: 'write', risk_tier: 2, schema: { type: 'object', properties: { title: { type: 'string' }, base: { type: 'string' } } } },
    { name: 'close_issue', action_class: 'destructive', risk_tier: 3, schema: { type: 'object', properties: { number: { type: 'number' } } } },
  ],
};

interface FakeRun {
  id: string; correlation_id: string; tool_name: string; actor_id: string; current_state: string;
  risk_tier: 1 | 2 | 3; ttl_expires_at: string | null; created_at: string; target: string | null;
}
const run = (n: number, over: Partial<FakeRun> = {}): FakeRun => ({
  id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`,
  correlation_id: `c-${n}`,
  tool_name: 'create_pull_request',
  actor_id: `agent-0${n}`,
  current_state: 'pending_approval',
  risk_tier: 2,
  ttl_expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
  created_at: new Date(Date.now() - 60_000 + n).toISOString(),
  target: 'acme/widgets',
  ...over,
});

let queue: FakeRun[];
let detailGate: Promise<void> | null;
let decide: ((kind: string) => Response) | null;

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, CATALOG);
  if (url.pathname === '/api/runs') return json(200, { runs: queue, next_cursor: null });
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  const m = /^\/api\/approval\/([^/]{1,64})\/(detail|approve|reject)$/.exec(url.pathname);
  if (m) {
    const r = queue.find(q => q.correlation_id === decodeURIComponent(m[1]!));
    if (m[2] === 'detail') {
      if (detailGate) await detailGate;
      if (!r) return json(404, { error: 'NOT_FOUND' });
      const cls = CATALOG.tools.find(t => t.name === r.tool_name)!.action_class;
      return json(200, {
        payload: r.tool_name === 'close_issue' ? { number: 57 } : { title: 'fix: retry', base: 'main' },
        binding_hash: 'a'.repeat(64), catalog_version: 'v1',
        tool_name: r.tool_name, action_class: cls, actor_id: r.actor_id, ttl_expires_at: r.ttl_expires_at,
      });
    }
    if (decide) return decide(m[2]!);
    return json(200, { status: m[2] === 'approve' ? 'approved' : 'rejected' });
  }
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  queue = [run(1), run(2)];
  detailGate = null;
  decide = null;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

function Wrap({ children }: { children: ReactNode }) {
  return <SWRConfig value={SWR_TEST_CONFIG}><ToastProvider>{children}</ToastProvider></SWRConfig>;
}

function renderPanel(r: FakeRun, onClose = vi.fn(), props: { stillQueued?: boolean } = {}) {
  const utils = render(
    <Wrap><ActionDetailPanel run={r} isOpen onClose={onClose} {...props} /></Wrap>,
  );
  return { ...utils, onClose };
}

// Fake setTimeout only (SWR and the fetch mocks keep working); the clock also
// moves with real time so user-event and findBy* don't stall.
function fakeTimers() {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
  return userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
}

const advance = (ms: number) => act(() => { vi.advanceTimersByTime(ms); });

// ---------------------------------------------------------------------------

describe('1. success state, then auto-close', () => {
  it.each([
    ['approve', 'Approve', 'Approved'],
    ['reject', 'Reject', 'Rejected'],
  ] as const)('%s: icon + "%s"… then closes after 1.2s', async (kind, button, word) => {
    const user = fakeTimers();
    const { onClose } = renderPanel(run(1));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: button })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: button }));

    const success = (await within(dialog).findByText(word)).closest('[data-success]')!;
    expect(success).toHaveAttribute('data-success', kind === 'approve' ? 'approved' : 'rejected');
    expect(success).toHaveAttribute('role', 'status');
    expect(success.querySelector(`svg[data-icon="${kind === 'approve' ? 'approved' : 'rejected'}"]`)).not.toBeNull();
    // The buttons are gone with the footer.
    expect(within(dialog).queryByRole('button', { name: button })).toBeNull();

    await advance(AUTO_CLOSE_MS - 250);
    expect(onClose).not.toHaveBeenCalled();
    await advance(300);
    expect(onClose).toHaveBeenCalledTimes(1);
    await advance(5000);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('a 202 quorum vote does not auto-close', async () => {
    decide = () => json(202, { status: 'pending', votes_so_far: 1, quorum_threshold: 2 });
    const user = fakeTimers();
    const { onClose } = renderPanel(run(1));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText(/Your vote recorded \(1\/2\)/);
    await advance(AUTO_CLOSE_MS * 5);
    expect(onClose).not.toHaveBeenCalled();
    expect(dialog.querySelector('[data-success]')).toBeNull();
  });

  it.each([
    ['APPROVAL_EXPIRED', 409],
    ['PAYLOAD_HASH_MISMATCH', 409],
    ['internal', 500],
  ])('an error (%s) does not auto-close', async (code, status) => {
    decide = () => json(status, { error: code });
    const user = fakeTimers();
    const { onClose } = renderPanel(run(1));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByRole('alert');
    await advance(AUTO_CLOSE_MS * 5);
    expect(onClose).not.toHaveBeenCalled();
  });

  it('"decided elsewhere" does not auto-close', async () => {
    fakeTimers();
    const onClose = vi.fn();
    const r = run(1);
    const { rerender } = render(<Wrap><ActionDetailPanel run={r} isOpen onClose={onClose} /></Wrap>);
    const dialog = await screen.findByRole('dialog');
    await within(dialog).findByText(/Approving lets/);
    rerender(<Wrap><ActionDetailPanel run={r} isOpen onClose={onClose} stillQueued={false} /></Wrap>);
    await within(dialog).findByText('No longer pending');
    await advance(AUTO_CLOSE_MS * 5);
    expect(onClose).not.toHaveBeenCalled();
  });

  it('closing by hand cancels the timer (onClose once, not again at 1.2s)', async () => {
    const user = fakeTimers();
    const { onClose } = renderPanel(run(1));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText('Approved');
    await user.click(within(dialog).getByRole('button', { name: 'Close panel' }));
    expect(onClose).toHaveBeenCalledTimes(1);
    await advance(AUTO_CLOSE_MS * 3);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('unmounting (another run opened) cancels the timer', async () => {
    const user = fakeTimers();
    const { onClose, unmount } = renderPanel(run(1));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText('Approved');
    unmount();
    await advance(AUTO_CLOSE_MS * 3);
    expect(onClose).not.toHaveBeenCalled();
  });

  it('in the queue: auto-close returns focus to the row; closing and opening another run within 1.2s keeps the new one open', async () => {
    const user = fakeTimers();
    render(
      <Wrap>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Pending approvals</h1>
        <RunsTable />
      </Wrap>,
    );
    const opener1 = await screen.findByRole('button', { name: 'Open create_pull_request requested by agent-01' });

    // Auto-close → focus back on the row's opener.
    await user.click(opener1);
    let dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText('Approved');
    await advance(AUTO_CLOSE_MS + 50);
    await advance(300); // the 250ms close animation
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(opener1));

    // Approve run 1 again, close by hand, open run 2 before the 1.2s would be up.
    await user.click(opener1);
    dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText('Approved');
    await user.keyboard('{Escape}');
    await advance(300);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await user.click(screen.getByRole('button', { name: 'Open create_pull_request requested by agent-02' }));
    dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    await waitFor(() => expect(dialog.querySelector('[data-approve-sentence]')).toHaveTextContent('Approving lets agent-02'));
    await advance(AUTO_CLOSE_MS * 3);
    expect(screen.getByRole('dialog', { name: 'create_pull_request' })).toBe(dialog);
    expect(dialog).not.toHaveAttribute('inert');
  });
});

describe('2. loading', () => {
  it('header from the row at once, a skeleton shaped like the sections, buttons disabled until the payload shows', async () => {
    const gate = deferred<void>();
    detailGate = gate.promise;
    renderPanel(run(1));
    const dialog = screen.getByRole('dialog', { name: 'create_pull_request' });
    // Header straight from the row data.
    expect(dialog).toHaveTextContent('agent-01');
    expect(within(dialog).getByText('Medium risk')).toBeInTheDocument();
    expect(dialog.querySelector('[data-panel-ttl] [data-ttl="ok"]')).not.toBeNull();

    const skeleton = await within(dialog).findByRole('status', { name: 'Loading action detail' });
    expect(skeleton).toHaveAttribute('aria-busy', 'true');
    expect([...skeleton.querySelectorAll('[data-skeleton-section]')].map(s => s.getAttribute('data-skeleton-section')))
      .toEqual(['approve', 'why', 'payload', 'hash', 'note']);
    expect(skeleton.querySelectorAll('.skeleton-shimmer').length).toBeGreaterThan(0);

    const approve = within(dialog).getByRole('button', { name: 'Approve' });
    const reject = within(dialog).getByRole('button', { name: 'Reject' });
    expect(approve).toBeDisabled();
    expect(reject).toBeDisabled();
    expect(dialog.querySelector('[data-payload-fields]')).toBeNull();

    await act(async () => { gate.resolve(); });
    const fields = await waitFor(() => {
      const el = dialog.querySelector('[data-payload-fields]');
      expect(el).not.toBeNull();
      return el!;
    });
    expect(dialog.querySelector('[data-panel-skeleton]')).toBeNull();
    expect(dialog.querySelector('[data-panel-content]')).toHaveClass('fade-in');
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeEnabled();
    // Compact key: value rows.
    expect([...fields.querySelectorAll('[data-field]')].map(f => f.textContent!.replace(/\s+/g, ' ').trim()))
      .toEqual(['title: fix: retry', 'base: main']);
  });

  it('the shimmer and fade-in only animate without prefers-reduced-motion', () => {
    const css = readFileSync(join(__dirname, '..', 'app', 'globals.css'), 'utf8');
    const start = css.indexOf('@media (prefers-reduced-motion: no-preference)');
    expect(start).toBeGreaterThan(-1);
    // Find the end of that media block by brace depth.
    let depth = 0, end = -1;
    for (let i = css.indexOf('{', start); i < css.length; i++) {
      if (css[i] === '{') depth++;
      else if (css[i] === '}' && --depth === 0) { end = i; break; }
    }
    const inside = css.slice(start, end);
    const outside = css.slice(0, start) + css.slice(end);
    expect(inside).toMatch(/\.skeleton-shimmer\s*\{[^}]*animation:/);
    expect(inside).toMatch(/\.fade-in\s*\{[^}]*animation:/);
    expect(outside).not.toMatch(/\.skeleton-shimmer\s*\{[^}]*animation:/);
    expect(outside).not.toMatch(/\.fade-in\s*\{[^}]*animation:/);
  });
});

describe('3. destructive type-to-confirm in the fixed footer', () => {
  it('the input sits in the footer with the danger Approve, outside the scrolling body, and gates it', async () => {
    queue = [run(1, { tool_name: 'close_issue', risk_tier: 3 })];
    const user = userEvent.setup();
    renderPanel(queue[0]!);
    const dialog = screen.getByRole('dialog', { name: 'close_issue' });
    const input = await within(dialog).findByLabelText('Type the tool name to confirm');
    const footer = dialog.querySelector('[data-panel-footer]')!;
    const body = dialog.querySelector('[data-panel-body]')!;
    expect(footer.contains(input)).toBe(true);
    expect(body.contains(input)).toBe(false);
    const approve = within(footer as HTMLElement).getByRole('button', { name: 'Approve' });
    expect(approve).toHaveAttribute('data-variant', 'danger');
    expect(approve).toBeDisabled();
    await user.type(input, 'close_issu');
    expect(approve).toBeDisabled();
    await user.type(input, 'e');
    expect(approve).toBeEnabled();
  });

  it('a write action has no confirm input', async () => {
    renderPanel(run(1));
    const dialog = screen.getByRole('dialog');
    await within(dialog).findByText(/Approving lets/);
    expect(within(dialog).queryByLabelText('Type the tool name to confirm')).toBeNull();
  });

  it('when acting is blocked (time up) the footer says why instead of asking to type', async () => {
    queue = [run(1, { tool_name: 'close_issue', risk_tier: 3, ttl_expires_at: new Date(Date.now() - 5000).toISOString() })];
    renderPanel(queue[0]!);
    const dialog = screen.getByRole('dialog');
    await within(dialog).findByText(/Approving lets/);
    expect(dialog.querySelector('[data-panel-footer] [data-blocked-reason]')).not.toBeNull();
    expect(within(dialog).queryByLabelText('Type the tool name to confirm')).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
  });
});
