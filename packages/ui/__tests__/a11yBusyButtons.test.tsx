import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import { ThemeProvider } from 'next-themes';

const push = vi.fn();
vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push, replace: vi.fn() }) }));

import { Button } from '@/components/ui/Button';
import { ActionDetailPanel } from '@/components/queue/ActionDetailPanel';
import { ToastProvider } from '@/components/ui/Toast';
import { BrandLoaderProvider } from '@/components/brand/BrandLoaderProvider';
import LoginPage from '@/app/login/page';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Accessibility round, A2 and additions 2 and 4: buttons whose request is in
// flight keep keyboard focus (aria-disabled, not disabled), still look
// disabled, and their handlers ignore repeat presses with a synchronous guard.
// Exactly one request per decision, however it is pressed. Focus never falls
// to the page body when a request ends.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}

describe('Button busy', () => {
  it('stays focusable and aria-disabled (aria-busy only when loading), ignores clicks and Enter, and keeps the disabled look', async () => {
    const onClick = vi.fn();
    const { rerender } = render(<Button onClick={onClick} busy>Go</Button>);
    const b = screen.getByRole('button', { name: 'Go' });
    b.focus();
    expect(b).toHaveFocus();
    expect(b).not.toBeDisabled();
    expect(b).toHaveAttribute('aria-disabled', 'true');
    expect(b).not.toHaveAttribute('aria-busy');
    // Disabled look for aria-disabled, and hover styles only when usable.
    expect(b.className).toMatch(/aria-disabled:opacity-50/);
    expect(b.className).toMatch(/aria-disabled:cursor-not-allowed/);
    expect(b.className).not.toMatch(/enabled:hover:/);
    fireEvent.click(b);
    await userEvent.setup().keyboard('{Enter}');
    expect(onClick).not.toHaveBeenCalled();

    rerender(<Button onClick={onClick} loading>Go</Button>);
    expect(b).toHaveAttribute('aria-busy', 'true');
    expect(b).toHaveAttribute('aria-disabled', 'true');
    fireEvent.click(b);
    expect(onClick).not.toHaveBeenCalled();

    rerender(<Button onClick={onClick}>Go</Button>);
    expect(b).not.toHaveAttribute('aria-disabled');
    fireEvent.click(b);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('a busy submit button does not submit its form', () => {
    const onSubmit = vi.fn((e: { preventDefault: () => void }) => e.preventDefault());
    render(<form onSubmit={onSubmit}><Button type="submit" busy>Send</Button></form>);
    fireEvent.click(screen.getByRole('button', { name: 'Send' }));
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('the variants hover only when usable (live:), never on an aria-disabled button', () => {
    render(<><Button variant="primary">P</Button><Button variant="secondary">S</Button><Button variant="ghost">G</Button><Button variant="danger">D</Button></>);
    for (const name of ['P', 'S', 'G', 'D']) {
      const cls = screen.getByRole('button', { name }).className;
      expect(cls).toMatch(/live:hover:/);
      expect(cls).not.toMatch(/(^|\s)hover:/);
    }
  });
});

// ── Approval panel ───────────────────────────────────────────────────────────

const RUN = {
  id: '00000000-0000-4000-8000-000000000001', correlation_id: 'c-1', tool_name: 'create_pull_request', actor_id: 'agent-01',
  current_state: 'pending_approval', risk_tier: 2 as const, ttl_expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
  created_at: new Date(Date.now() - 60_000).toISOString(), target: 'acme/widgets',
};
const DESTRUCTIVE = { ...RUN, tool_name: 'close_issue', risk_tier: 3 as const };

let detailFor: (id: string) => Response;
let decide: (kind: 'approve' | 'reject') => Promise<Response>;
let auditRes: () => Response;
const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/audit') return auditRes();
  if (url.pathname === '/api/auth/login') return decide('approve');
  const m = url.pathname.match(/^\/api\/approval\/([^/]+)\/(detail|approve|reject)$/);
  if (m?.[2] === 'detail') return detailFor(m[1]!);
  if (m && (init?.method ?? 'GET') === 'POST') return decide(m[2] as 'approve' | 'reject');
  throw new Error(`unexpected ${url.toString()}`);
});
const posts = (kind: string) => fetchMock.mock.calls.filter(([u]) => String(u).endsWith(`/${kind}`));

/** A decision answer held until release() is called. */
function held(answer: Response) {
  let release!: () => void;
  const p = new Promise<Response>(r => { release = () => r(answer); });
  return { promise: p, release: () => act(async () => { release(); await p; }) };
}

beforeEach(() => {
  detailFor = () => json(200, {
    payload: { title: 'x' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
    tool_name: RUN.tool_name, action_class: 'write', actor_id: RUN.actor_id, ttl_expires_at: null,
  });
  auditRes = () => json(200, { events: [], next_cursor: null });
  decide = async () => json(200, { status: 'approved' });
  fetchMock.mockClear();
  push.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

function renderPanel(run: typeof RUN | typeof DESTRUCTIVE = RUN, props: Partial<Parameters<typeof ActionDetailPanel>[0]> = {}) {
  const utils = render(
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Queue</h1>
        <ActionDetailPanel run={run} isOpen onClose={() => {}} onQueueChanged={() => {}} {...props} />
      </ToastProvider>
    </SWRConfig>,
  );
  return { ...utils, dialog: screen.getByRole('dialog', { name: run.tool_name }) };
}
async function ready(dialog: HTMLElement, name = 'Approve') {
  await within(dialog).findByText(/Approving lets/);
  const b = within(dialog).getByRole('button', { name });
  await waitFor(() => expect(b).toBeEnabled());
  return b;
}

describe.each(['approve', 'reject'] as const)('%s: one request however it is pressed', (kind) => {
  const label = kind === 'approve' ? 'Approve' : 'Reject';
  const busyLabel = kind === 'approve' ? 'Approving…' : 'Rejecting…';

  it('double click sends exactly one request', async () => {
    const answer = held(json(200, { status: kind === 'approve' ? 'approved' : 'rejected' }));
    decide = () => answer.promise;
    const { dialog } = renderPanel();
    const b = await ready(dialog, label);
    await userEvent.setup().dblClick(b);
    expect(posts(kind)).toHaveLength(1);
    await answer.release();
    expect(posts(kind)).toHaveLength(1);
  });

  it('two clicks before React re-renders (the handler guard, not just the busy state) send one request', async () => {
    const answer = held(json(200, { status: kind === 'approve' ? 'approved' : 'rejected' }));
    decide = () => answer.promise;
    const { dialog } = renderPanel();
    const b = await ready(dialog, label);
    act(() => { b.click(); b.click(); b.click(); });
    expect(posts(kind)).toHaveLength(1);
    await answer.release();
  });

  it('repeated Enter sends one request; the button keeps focus, aria-disabled (not disabled), and looks disabled', async () => {
    const answer = held(json(200, { status: kind === 'approve' ? 'approved' : 'rejected' }));
    decide = () => answer.promise;
    const { dialog } = renderPanel();
    const b = await ready(dialog, label);
    b.focus();
    const user = userEvent.setup();
    await user.keyboard('{Enter}');
    const busy = await within(dialog).findByRole('button', { name: busyLabel });
    expect(busy).toBe(b);
    await user.keyboard('{Enter}{Enter}{Enter}');
    expect(posts(kind)).toHaveLength(1);
    expect(b).toHaveFocus();
    expect(b).not.toBeDisabled();
    expect(b).toHaveAttribute('aria-disabled', 'true');
    expect(b).toHaveAttribute('aria-busy', 'true');
    // The other decision button is in flight too: aria-disabled, ignores presses.
    const other = within(dialog).getByRole('button', { name: kind === 'approve' ? 'Reject' : 'Approve' });
    expect(other).toHaveAttribute('aria-disabled', 'true');
    fireEvent.click(other);
    expect(posts(kind === 'approve' ? 'reject' : 'approve')).toHaveLength(0);
    await answer.release();
  });

  it('after success focus moves to the success message inside the panel, never the body', async () => {
    const answer = held(json(200, { status: kind === 'approve' ? 'approved' : 'rejected' }));
    decide = () => answer.promise;
    const { dialog } = renderPanel();
    const b = await ready(dialog, label);
    b.focus();
    await userEvent.setup().keyboard('{Enter}');
    await answer.release();
    const success = await waitFor(() => { const el = dialog.querySelector<HTMLElement>('[data-success]'); expect(el).not.toBeNull(); return el!; });
    await waitFor(() => expect(success).toHaveFocus());
    expect(document.activeElement).not.toBe(document.body);
  });

  it('after an error that ends acting here (natively disabled buttons) focus goes to the error, inside the panel', async () => {
    decide = async () => json(409, { error: 'APPROVAL_EXPIRED' });
    const { dialog } = renderPanel();
    const b = await ready(dialog, label);
    b.focus();
    await userEvent.setup().keyboard('{Enter}');
    const alert = await within(dialog).findByRole('alert');
    expect(b).toBeDisabled(); // unavailable now, so native disabled
    await waitFor(() => expect(alert).toHaveFocus());
  });

  it('after an error that leaves the buttons usable, focus stays on the button', async () => {
    decide = async () => json(500, { error: 'INTERNAL' });
    const { dialog } = renderPanel();
    const b = await ready(dialog, label);
    b.focus();
    await userEvent.setup().keyboard('{Enter}');
    await within(dialog).findByRole('alert');
    await waitFor(() => expect(b).toBeEnabled());
    expect(b).toHaveFocus();
    expect(b).not.toHaveAttribute('aria-disabled');
  });
});

describe('destructive approve and quorum votes', () => {
  beforeEach(() => {
    detailFor = () => json(200, {
      payload: { owner: 'acme', repo: 'widgets', number: 7 }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
      tool_name: 'close_issue', action_class: 'destructive', actor_id: RUN.actor_id, ttl_expires_at: null, quorum_threshold: 2, votes_so_far: 0,
    });
  });

  it('danger Approve: native disabled until confirmed; then double click and repeated Enter send one vote', async () => {
    const answer = held(json(202, { status: 'vote_recorded', votes_so_far: 1, quorum_threshold: 2 }));
    decide = () => answer.promise;
    const { dialog } = renderPanel(DESTRUCTIVE);
    await within(dialog).findByText(/Approving lets/);
    const approve = within(dialog).getByRole('button', { name: 'Approve' });
    expect(approve).toBeDisabled(); // not confirmed: unavailable, so native disabled
    const user = userEvent.setup();
    await user.type(within(dialog).getByLabelText('Type the tool name to confirm'), 'close_issue');
    await waitFor(() => expect(approve).toBeEnabled());
    await user.dblClick(approve);
    approve.focus();
    await user.keyboard('{Enter}{Enter}');
    expect(posts('approve')).toHaveLength(1);
    expect(approve).toHaveAttribute('aria-disabled', 'true');
    await answer.release();
  });

  it('a recorded vote moves focus to the vote message, which sits in a live region that was already there', async () => {
    const answer = held(json(202, { status: 'vote_recorded', votes_so_far: 1, quorum_threshold: 2 }));
    decide = () => answer.promise;
    const { dialog } = renderPanel(DESTRUCTIVE);
    await within(dialog).findByText(/Approving lets/);
    const live = dialog.querySelector('[data-panel-live]')!;
    expect(live).toHaveAttribute('role', 'status');
    expect(live).toBeEmptyDOMElement();
    const user = userEvent.setup();
    await user.type(within(dialog).getByLabelText('Type the tool name to confirm'), 'close_issue');
    const approve = within(dialog).getByRole('button', { name: 'Approve' });
    approve.focus();
    await user.keyboard('{Enter}');
    await answer.release();
    const vote = await waitFor(() => { const el = dialog.querySelector<HTMLElement>('[data-vote-recorded]'); expect(el).not.toBeNull(); return el!; });
    expect(dialog.querySelector('[data-panel-live]')).toBe(live); // same element, now with the message
    expect(live).toContainElement(vote);
    expect(live).toHaveTextContent('Your vote recorded (1/2)');
    await waitFor(() => expect(vote).toHaveFocus());
    expect(within(dialog).getByRole('button', { name: 'Vote recorded' })).toBeDisabled(); // already voted: native disabled
  });
});

describe('decided elsewhere and Retry in the panel', () => {
  it('"No longer pending" appears inside the live region that was there before; focus on a disabled button moves to the reason', async () => {
    const { dialog, rerender } = renderPanel();
    const approve = await ready(dialog);
    const live = dialog.querySelector('[data-panel-live]')!;
    approve.focus();
    rerender(
      <SWRConfig value={SWR_TEST_CONFIG}>
        <ToastProvider>
          <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Queue</h1>
          <ActionDetailPanel run={RUN} isOpen onClose={() => {}} onQueueChanged={() => {}} stillQueued={false} />
        </ToastProvider>
      </SWRConfig>,
    );
    await waitFor(() => expect(live).toHaveTextContent('No longer pending'));
    expect(dialog.querySelector('[data-panel-live]')).toBe(live);
    expect(approve).toBeDisabled();
    await waitFor(() => expect(dialog.querySelector('[data-blocked-reason]')).toHaveFocus());
  });

  it('Retry after the detail failed to load: focus moves into the reloaded content, not the body', async () => {
    let fail = true;
    detailFor = () => fail ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : json(200, {
      payload: { title: 'x' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
      tool_name: RUN.tool_name, action_class: 'write', actor_id: RUN.actor_id, ttl_expires_at: null,
    });
    const { dialog } = renderPanel();
    const retry = await within(dialog).findByRole('button', { name: 'Retry' });
    retry.focus();
    fail = false;
    await userEvent.setup().keyboard('{Enter}');
    const content = await waitFor(() => { const el = dialog.querySelector<HTMLElement>('[data-panel-content]'); expect(el).not.toBeNull(); return el!; });
    await waitFor(() => expect(content).toHaveFocus());
  });

  it('Retry after the escalation reason failed: focus moves to that section once it loads', async () => {
    let fail = true;
    auditRes = () => fail ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : json(200, { events: [], next_cursor: null });
    const { dialog } = renderPanel();
    const box = await within(dialog).findByText("Couldn’t load the escalation reason.");
    const retry = within(box.closest('[data-error-kind]') as HTMLElement).getByRole('button', { name: 'Retry' });
    retry.focus();
    fail = false;
    await userEvent.setup().keyboard('{Enter}');
    await waitFor(() => expect(dialog.querySelector('[data-section="why"]')).toHaveFocus());
    expect(within(dialog).queryByText("Couldn’t load the escalation reason.")).toBeNull();
  });
});

// ── Login ────────────────────────────────────────────────────────────────────

function renderLogin() {
  render(
    <ThemeProvider attribute="class" defaultTheme="light">
      <BrandLoaderProvider>
        <LoginPage />
      </BrandLoaderProvider>
    </ThemeProvider>,
  );
  return { input: screen.getByLabelText('Approver token') as HTMLInputElement, button: screen.getByRole('button', { name: 'Sign in' }) };
}
const loginCalls = () => fetchMock.mock.calls.filter(([u]) => String(u) === '/api/auth/login');

describe('login', () => {
  it('a wrong token: focus goes to the token field (text selected), which points at the error', async () => {
    decide = async () => json(401, { error: 'UNAUTHENTICATED' });
    const { input, button } = renderLogin();
    const user = userEvent.setup();
    await user.type(input, 'wrong-token');
    button.focus();
    await user.keyboard('{Enter}');
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Invalid token');
    await waitFor(() => expect(input).toHaveFocus());
    expect(input.selectionStart).toBe(0);
    expect(input.selectionEnd).toBe('wrong-token'.length);
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input.getAttribute('aria-describedby')).toContain(alert.id);
  });

  it('while signing in the button keeps focus and is aria-disabled; repeated Enter and clicks send one request', async () => {
    const answer = held(json(401, { error: 'UNAUTHENTICATED' }));
    decide = () => answer.promise;
    const { input, button } = renderLogin();
    const user = userEvent.setup();
    await user.type(input, 'tok');
    button.focus();
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('button', { name: 'Signing in…' })).toBe(button);
    await user.keyboard('{Enter}{Enter}');
    await user.dblClick(button);
    expect(loginCalls()).toHaveLength(1);
    expect(button).toHaveFocus();
    expect(button).not.toBeDisabled();
    expect(button).toHaveAttribute('aria-disabled', 'true');
    await answer.release();
  });

  it('Enter in the field twice before React re-renders sends one request (handler guard)', async () => {
    const answer = held(json(401, { error: 'UNAUTHENTICATED' }));
    decide = () => answer.promise;
    const { input } = renderLogin();
    fireEvent.change(input, { target: { value: 'tok' } });
    const form = input.closest('form')!;
    act(() => { form.requestSubmit(); form.requestSubmit(); });
    expect(loginCalls()).toHaveLength(1);
    await answer.release();
  });

  it('a network error keeps focus on the button, usable again', async () => {
    decide = () => Promise.reject(new TypeError('Failed to fetch'));
    const { input, button } = renderLogin();
    const user = userEvent.setup();
    await user.type(input, 'tok');
    button.focus();
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent('Network error');
    await waitFor(() => expect(button).not.toHaveAttribute('aria-disabled'));
    expect(button).toHaveFocus();
  });

  it('after a successful sign-in it stays busy until the page changes (no second request)', async () => {
    decide = async () => json(200, { ok: true });
    const { input, button } = renderLogin();
    const user = userEvent.setup();
    await user.type(input, 'tok');
    button.focus();
    await user.keyboard('{Enter}');
    await waitFor(() => expect(loginCalls()).toHaveLength(1));
    await user.keyboard('{Enter}');
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(loginCalls()).toHaveLength(1);
  });
});
