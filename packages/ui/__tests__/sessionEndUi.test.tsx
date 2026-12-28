import { act, render, screen, waitFor, within, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import useSWR, { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { ThemeProvider } from 'next-themes';

const nav = vi.hoisted(() => ({ path: '/', push: vi.fn() }));
vi.mock('next/navigation', () => ({ usePathname: () => nav.path, useRouter: () => ({ push: nav.push, replace: vi.fn() }) }));
const hardNavigate = vi.hoisted(() => vi.fn());
vi.mock('@/lib/hardNavigate', () => ({ hardNavigate: (url: string) => hardNavigate(url) }));

import { ActionDetailPanel, SESSION_ENDED_TEXT, UNCONFIRMED_TEXT, sessionEndedAfterUnconfirmedText } from '@/components/queue/ActionDetailPanel';
import { APP_URL_INVALID_TEXT, APP_URL_NOT_SET_TEXT, FORBIDDEN_TEXT, INVALID_TOKEN_TEXT, errorCode, loginErrorText } from '@/lib/loginErrors';
import { SessionEndedBanner, SessionEndedDialog, SessionSWRConfig } from '@/components/layout/SessionEnded';
import { RunsTable } from '@/components/queue/RunsTable';
import { ToastProvider } from '@/components/ui/Toast';
import { BrandLoaderProvider } from '@/components/brand/BrandLoaderProvider';
import LoginPage from '@/app/login/page';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { assertOk, fetchJson } from '@/lib/fetchJson';
import { GATEWAY_AUTH_TEXT } from '@/lib/gatewayErrors';
import { provesNoConnection } from '@/lib/gateway';
import { safeNext, signInUrl } from '@/lib/nextPath';
import { isSessionEndAnswer, isSessionEnded, markSessionEnded } from '@/lib/sessionEnd';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}
const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
const UI_401 = () => json(401, { error: 'UNAUTHENTICATED' });
const tick = () => new Promise(r => setTimeout(r, 0));

const run = {
  id: '00000000-0000-4000-8000-000000000001',
  correlation_id: 'c-1',
  tool_name: 'create_pull_request',
  actor_id: 'agent-01',
  current_state: 'pending_approval',
  risk_tier: 2 as const,
  ttl_expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
  created_at: new Date(Date.now() - 60_000).toISOString(),
  target: 'acme/widgets',
};

let decide: () => Promise<Response>;
let detailRes: () => Response;
let other: (url: URL) => Response | undefined;
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  const o = other(url);
  if (o) return o;
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  if (url.pathname === '/api/approval/c-1/detail') return detailRes();
  if (url.pathname === '/api/approval/c-1/approve' || url.pathname === '/api/approval/c-1/reject') return decide();
  throw new Error(`unexpected ${url.toString()}`);
});
const decisionCalls = () => fetchMock.mock.calls.filter(([u]) => /\/(approve|reject)$/.test(String(u)));

beforeEach(() => {
  nav.path = '/';
  nav.push.mockClear();
  hardNavigate.mockClear();
  window.history.replaceState(null, '', '/');
  fetchMock.mockClear();
  other = () => undefined;
  detailRes = () => json(200, {
    payload: { title: 'x' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
    tool_name: run.tool_name, action_class: 'write', actor_id: run.actor_id, ttl_expires_at: null,
  });
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

// ── next= allowlist ──────────────────────────────────────────────────────────

describe('next= must match the allowlist exactly', () => {
  it.each(['/', '/history', '/audit', '/system'])('%s is allowed', (p) => {
    expect(safeNext(p)).toBe(p);
  });

  it.each([
    '//evil.example', '/\\evil', '/\\evil.example', '\\\\evil.example', 'https://evil.example', 'http:/evil.example',
    '/history?x=1', '/history#x', '/history/', '/history/../audit', '/History', ' /history', '/history ',
    '%2Fhistory', '/%2Fhistory', '%2F%2Fevil.example', '/login', '/api/runs', '', null, undefined,
  ])('%j falls back to the queue', (raw) => {
    expect(safeNext(raw)).toBe('/');
  });

  // What the login page does: URLSearchParams decodes once, then the exact match.
  it.each([
    ['?next=%2Fhistory', '/history'],
    ['?next=/audit', '/audit'],
    ['?next=%2F%2Fevil.example', '/'],
    ['?next=//evil.example', '/'],
    ['?next=/%5Cevil', '/'],
    ['?next=%2F%5Cevil.example', '/'],
    ['?next=%252Fhistory', '/'],
    ['?next=%2Fhistory%3Fx%3D1', '/'],
    ['?next=/history?x=1', '/'],
    ['?next=%2Fhistory%23frag', '/'],
    ['?next=https%3A%2F%2Fevil.example', '/'],
    ['?next=%2Fhistory%00', '/'],
    ['?next=/system&next=//evil.example', '/system'],
    ['?next=//evil.example&next=/system', '/'],
    ['', '/'],
  ])('login query %j → %s', (search, expected) => {
    expect(safeNext(new URLSearchParams(search).get('next'))).toBe(expected);
  });

  it('sign-in URLs carry next only for allowed pages other than the queue', () => {
    expect(signInUrl('/history')).toBe('/login?next=%2Fhistory');
    expect(signInUrl('/system')).toBe('/login?next=%2Fsystem');
    expect(signInUrl('/')).toBe('/login');
    expect(signInUrl('//evil.example')).toBe('/login');
    expect(signInUrl('/history/x')).toBe('/login');
  });
});

describe('the login page returns only to an allowed page', () => {
  function renderLogin() {
    render(
      <ThemeProvider attribute="class" defaultTheme="light">
        <BrandLoaderProvider><LoginPage /></BrandLoaderProvider>
      </ThemeProvider>,
    );
  }
  it.each([
    ['?next=%2Fhistory', '/history'],
    ['?next=%2F%2Fevil.example', '/'],
    ['?next=/%5Cevil', '/'],
    ['?next=%252Fsystem', '/'],
    ['?next=%2Faudit%3Fevent_type%3Dx', '/'],
    ['', '/'],
  ])('%j → router.push(%s)', async (search, expected) => {
    window.history.replaceState(null, '', `/login${search}`);
    other = (url) => url.pathname === '/api/auth/login' ? json(200, { ok: true }) : undefined;
    renderLogin();
    await userEvent.type(screen.getByLabelText('Approver token'), 'tok');
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(nav.push).toHaveBeenCalledTimes(1), { timeout: 3000 });
    expect(nav.push).toHaveBeenCalledWith(expected);
  });
});

// ── What ends the session ────────────────────────────────────────────────────

describe('only the UI’s own 401 UNAUTHENTICATED ends the session', () => {
  it('isSessionEndAnswer', () => {
    expect(isSessionEndAnswer(401, 'UNAUTHENTICATED')).toBe(true);
    expect(isSessionEndAnswer(401, 'Unauthorized')).toBe(false);     // the gateway's own 401
    expect(isSessionEndAnswer(502, 'GATEWAY_AUTH_FAILED')).toBe(false);
    expect(isSessionEndAnswer(401, 'INVALID_TOKEN')).toBe(false);    // a wrong token at sign-in
    expect(isSessionEndAnswer(401, null)).toBe(false);
    expect(isSessionEndAnswer(403, 'UNAUTHENTICATED')).toBe(false);
  });

  it.each([
    [json(401, { error: 'Unauthorized' }), 'a gateway 401 that reached the browser'],
    [json(502, { error: 'GATEWAY_AUTH_FAILED' }), 'the proxy’s GATEWAY_AUTH_FAILED'],
    [new Response('<html>401</html>', { status: 401 }), 'a 401 with no code'],
  ])('%s (%s) does not', async (res) => {
    await expect(assertOk(res)).rejects.toThrow();
    await tick();
    expect(isSessionEnded()).toBe(false);
  });

  it('the UI’s 401 UNAUTHENTICATED does', async () => {
    await expect(assertOk(UI_401())).rejects.toMatchObject({ sessionEnded: true });
    await tick();
    expect(isSessionEnded()).toBe(true);
  });
});

describe('provesNoConnection: only causes showing no connection was made', () => {
  const te = (cause: unknown) => new TypeError('fetch failed', { cause });
  const coded = (code: string) => Object.assign(new Error(code), { code });
  it.each(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'UND_ERR_CONNECT_TIMEOUT'])('%s → yes', (code) => {
    expect(provesNoConnection(te(coded(code)))).toBe(true);
  });
  it.each(['UND_ERR_SOCKET', 'ECONNRESET', 'EPIPE', 'ETIMEDOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT'])('%s → no', (code) => {
    expect(provesNoConnection(te(coded(code)))).toBe(false);
  });
  it('no cause, or a cause with no code → no', () => {
    expect(provesNoConnection(new TypeError('fetch failed'))).toBe(false);
    expect(provesNoConnection(te(new Error('other side closed')))).toBe(false);
  });
  it('every address refused (AggregateError) → yes; one of them got further → no', () => {
    expect(provesNoConnection(te(new AggregateError([coded('ECONNREFUSED'), coded('ECONNREFUSED')])))).toBe(true);
    expect(provesNoConnection(te(new AggregateError([coded('ECONNREFUSED'), coded('ECONNRESET')])))).toBe(false);
    expect(provesNoConnection(te(new AggregateError([])))).toBe(false);
  });
});

// ── The open decision panel ──────────────────────────────────────────────────

function renderPanel(extra: ReactNode = null) {
  const onQueueChanged = vi.fn();
  const onClose = vi.fn();
  render(
    <SessionSWRConfig>
      <SWRConfig value={SWR_TEST_CONFIG}>
        <ToastProvider>
          <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Queue</h1>
          <ActionDetailPanel run={run} isOpen onClose={onClose} onQueueChanged={onQueueChanged} />
          {extra}
        </ToastProvider>
      </SWRConfig>
    </SessionSWRConfig>,
  );
  return { onQueueChanged, onClose };
}
async function panelReady() {
  const dialog = await screen.findByRole('dialog');
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled());
  return dialog;
}

describe.each([
  ['Approve', 'approved'],
  ['Reject', 'rejected'],
] as const)('%s answered by the UI’s own 401', (button, word) => {
  it(`says nothing was ${word}, never looks like success, and stops acting`, async () => {
    decide = async () => UI_401();
    const { onQueueChanged } = renderPanel();
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: button }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(`Your session ended before this was sent. Nothing was ${word}.`);
    expect(dialog.querySelector('[data-success]')).toBeNull();
    expect(screen.queryByText(/^(Approved|Rejected)\b/)).toBeNull(); // no success toast
    expect(onQueueChanged).not.toHaveBeenCalled();
    expect(isSessionEnded()).toBe(true);
    // Unavailable now: native disabled. The reason says only what this panel did.
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeDisabled();
    expect(dialog.querySelector('[data-blocked-reason]')).toHaveTextContent(SESSION_ENDED_TEXT);
    expect(within(dialog).getByRole('button', { name: 'Sign in' })).toBeEnabled();
    expect(decisionCalls()).toHaveLength(1);
  });
});

describe('the session ends while the panel is open (another request got the 401)', () => {
  it('panel stays open and read-only; the typed note is kept; nothing claims the run is undecided or that anything was approved/rejected', async () => {
    const { onClose } = renderPanel();
    const dialog = await panelReady();
    const note = within(dialog).getByLabelText('Rejection note (optional)') as HTMLTextAreaElement;
    await userEvent.type(note, 'Wrong repo');

    act(() => { markSessionEnded(); });

    expect(dialog.querySelector('[data-blocked-reason]')).toHaveTextContent(SESSION_ENDED_TEXT);
    expect(dialog).not.toHaveTextContent(/Nothing was (approved|rejected)/);
    expect(dialog).not.toHaveTextContent(/still pending|undecided/i);
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeDisabled();
    expect(note.value).toBe('Wrong repo');
    expect(note).toHaveAttribute('readonly');
    expect(note).not.toBeDisabled();
    expect(dialog).toHaveTextContent('Not sent: your session ended.');
    expect(onClose).not.toHaveBeenCalled();
    expect(decisionCalls()).toHaveLength(0);
  });

  it('a detail load refused by the UI shows "Your session has ended" with Sign in, not the raw code', async () => {
    detailRes = UI_401;
    renderPanel();
    const dialog = await screen.findByRole('dialog');
    const box = await waitFor(() => { const b = dialog.querySelector('[data-error-kind="session"]'); expect(b).not.toBeNull(); return b as HTMLElement; });
    expect(box).toHaveTextContent('Your session has ended');
    expect(within(box).getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(dialog).not.toHaveTextContent('UNAUTHENTICATED');
  });
});

describe('the gateway refusing the UI’s token is not the end of the session', () => {
  it('approve answered 502 GATEWAY_AUTH_FAILED → its own readable error; session still on; buttons usable', async () => {
    decide = async () => json(502, { error: 'GATEWAY_AUTH_FAILED' });
    const { onQueueChanged } = renderPanel(<SessionEndedDialog />);
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(GATEWAY_AUTH_TEXT);
    await tick();
    expect(isSessionEnded()).toBe(false);
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(onQueueChanged).not.toHaveBeenCalled();
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled();
  });

  it('a raw gateway 401 {error:"Unauthorized"} doesn’t end the session either', async () => {
    decide = async () => json(401, { error: 'Unauthorized' });
    renderPanel(<SessionEndedDialog />);
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByRole('alert');
    await tick();
    expect(isSessionEnded()).toBe(false);
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  it('a table load answered GATEWAY_AUTH_FAILED explains it and offers Retry', async () => {
    other = (url) => url.pathname === '/api/runs' ? json(502, { error: 'GATEWAY_AUTH_FAILED' }) : undefined;
    render(<SWRConfig value={SWR_TEST_CONFIG}><RunsTable /></SWRConfig>);
    expect(await screen.findByText(GATEWAY_AUTH_TEXT)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(isSessionEnded()).toBe(false);
  });
});

describe('approve/reject: "nothing was sent" only when that is proven', () => {
  it.each([
    [502, { error: 'GATEWAY_CONNECTION_LOST' }],
    [502, { error: 'GATEWAY_TIMEOUT' }],
    [502, { error: 'GATEWAY_BAD_RESPONSE' }],
    [500, { error: 'internal' }],
    [503, { error: 'UNAVAILABLE' }],
    [500, null],
  ])('%i %j → "Couldn’t confirm", queue refreshed, no success', async (status, body) => {
    decide = async () => body === null ? new Response('<html>500</html>', { status }) : json(status, body);
    const { onQueueChanged } = renderPanel();
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent(UNCONFIRMED_TEXT);
    expect(alert).not.toHaveTextContent('Nothing was sent');
    expect(onQueueChanged).toHaveBeenCalledTimes(1);
    expect(dialog.querySelector('[data-success]')).toBeNull();
  });

  it.each(['Approve', 'Reject'])('%s: 502 GATEWAY_UNREACHABLE (no connection made) → "Nothing was sent"', async (button) => {
    decide = async () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    const { onQueueChanged } = renderPanel();
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: button }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent("Can’t reach the gateway. Nothing was sent");
    expect(onQueueChanged).not.toHaveBeenCalled();
  });
});

// ── Dialog, banner, sign-in, polling ─────────────────────────────────────────

describe('the session-ended dialog and the rejection note', () => {
  it('Sign in with an unsent note asks first; "Sign in anyway" leaves; Escape keeps the panel open', async () => {
    const { onClose } = renderPanel(<SessionEndedDialog />);
    const panel = await panelReady();
    await userEvent.type(within(panel).getByLabelText('Rejection note (optional)'), 'Keep me');

    act(() => { markSessionEnded(); });
    const alert = await screen.findByRole('alertdialog');
    expect(alert).toHaveAccessibleName('Your session has ended');
    await waitFor(() => expect(alert.contains(document.activeElement)).toBe(true));

    // Escape closes only the session dialog.
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    await userEvent.click(within(panel).getByRole('button', { name: 'Sign in' }));
    const confirm = await screen.findByRole('alertdialog');
    expect(confirm).toHaveAccessibleName('Leave without sending your rejection note?');
    expect(confirm).toHaveAccessibleDescription(/hasn’t been sent, and it isn’t kept/);
    expect(hardNavigate).not.toHaveBeenCalled();
    await waitFor(() => expect(confirm.contains(document.activeElement)).toBe(true));

    await userEvent.click(within(confirm).getByRole('button', { name: 'Stay on this page' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(hardNavigate).not.toHaveBeenCalled();
    expect((within(panel).getByLabelText('Rejection note (optional)') as HTMLTextAreaElement).value).toBe('Keep me');

    await userEvent.click(within(panel).getByRole('button', { name: 'Sign in' }));
    await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Sign in anyway' }));
    expect(hardNavigate).toHaveBeenCalledWith('/login');
  });

  it('with no note, Sign in leaves straight away, back to this page', async () => {
    nav.path = '/history';
    window.history.replaceState(null, '', '/history');
    render(<><SessionEndedBanner /><SessionEndedDialog /></>);
    act(() => { markSessionEnded(); });
    await userEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Sign in' }));
    expect(hardNavigate).toHaveBeenCalledWith('/login?next=%2Fhistory');
  });

  it('nothing shows on the login page itself', () => {
    nav.path = '/login';
    render(<><SessionEndedBanner /><SessionEndedDialog /></>);
    act(() => { markSessionEnded(); });
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.querySelector('[data-session-banner]')).toBeNull();
  });
});

function Poller() {
  const { data, error } = useSWR<{ n: number }>('/api/poll', (u: string) => fetchJson(u), { refreshInterval: 30 });
  return <p data-poll>{error ? 'error' : data ? `n=${data.n}` : 'loading'}</p>;
}

describe('polling', () => {
  it('stops after the UI’s 401: no more requests; the banner stays after "Stay on this page"', async () => {
    let n = 0;
    let ended = false;
    other = (url) => url.pathname === '/api/poll' ? (ended ? UI_401() : json(200, { n: ++n })) : undefined;
    const polls = () => fetchMock.mock.calls.filter(([u]) => String(u) === '/api/poll').length;
    render(
      <SessionSWRConfig>
        <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
          <SessionEndedBanner /><Poller /><SessionEndedDialog />
        </SWRConfig>
      </SessionSWRConfig>,
    );
    await waitFor(() => expect(polls()).toBeGreaterThanOrEqual(3));
    ended = true;
    await screen.findByRole('alertdialog');
    const after = polls();
    await new Promise(r => setTimeout(r, 300));
    expect(polls()).toBe(after);
    // The error that ended it was recorded, not dropped.
    expect(document.querySelector('[data-poll]')).toHaveTextContent('error');

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('alertdialog')).toBeNull();
    const banner = document.querySelector('[data-session-banner]')!;
    expect(banner).toHaveTextContent('Your session has ended');
    expect(within(banner as HTMLElement).getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('a table refused by the UI shows "Your session has ended" and Sign in, never the raw code', async () => {
    other = (url) => url.pathname === '/api/runs' ? UI_401() : undefined;
    render(<SessionSWRConfig><SWRConfig value={SWR_TEST_CONFIG}><RunsTable /></SWRConfig></SessionSWRConfig>);
    const box = await waitFor(() => { const b = document.querySelector('[data-error-kind="session"]'); expect(b).not.toBeNull(); return b as HTMLElement; });
    expect(box).toHaveTextContent('Your session has ended');
    expect(within(box).getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('UNAUTHENTICATED');
  });
});

// ── M10: one Sign in on screen, not one per box ──────────────────────────────

describe('M10: with the banner up, error boxes outside a panel say it in one line', () => {
  it('a table: one line and no Sign in of its own, because the banner’s stays visible after the dialog is dismissed', async () => {
    other = (url) => url.pathname === '/api/runs' ? UI_401() : undefined;
    render(<SessionSWRConfig><SWRConfig value={SWR_TEST_CONFIG}><SessionEndedBanner /><RunsTable /><SessionEndedDialog /></SWRConfig></SessionSWRConfig>);
    await screen.findByRole('alertdialog');
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('alertdialog')).toBeNull();
    const banner = document.querySelector('[data-session-banner]') as HTMLElement;
    expect(within(banner).getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    const box = await waitFor(() => { const b = document.querySelector('[data-error-kind="session"]'); expect(b).not.toBeNull(); return b as HTMLElement; });
    expect(box).toHaveAttribute('data-error-brief');
    expect(box).toHaveTextContent(/^Your session has ended, so this isn’t loaded or refreshed until you sign in again\.$/);
    expect(within(box).queryByRole('button')).toBeNull();
    expect(screen.getAllByRole('button', { name: 'Sign in' })).toHaveLength(1);
    expect(document.body).not.toHaveTextContent('UNAUTHENTICATED');
  });

  it('inside a panel (which covers the banner) the box keeps its own Sign in', async () => {
    detailRes = UI_401;
    renderPanel(<SessionEndedBanner />);
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(document.querySelector('[data-session-banner]')).not.toBeNull());
    const box = await waitFor(() => { const b = dialog.querySelector('[data-error-kind="session"]'); expect(b).not.toBeNull(); return b as HTMLElement; });
    expect(box).not.toHaveAttribute('data-error-brief');
    expect(within(box).getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
  });
});

// ── Login: each failure says what actually went wrong ────────────────────────

describe('loginErrorText', () => {
  it.each([
    [401, null, INVALID_TOKEN_TEXT],
    [403, null, FORBIDDEN_TEXT],
    [429, '300', 'Too many sign-in attempts. Try again in 5 minutes.'],
    [429, '61', 'Too many sign-in attempts. Try again in 2 minutes.'],
    [429, '60', 'Too many sign-in attempts. Try again in 1 minute.'],
    [429, '45', 'Too many sign-in attempts. Try again in 45 seconds.'],
    [429, '1', 'Too many sign-in attempts. Try again in 1 second.'],
    [429, null, 'Too many sign-in attempts. Try again later.'],
    [429, 'Wed, 21 Oct 2026 07:28:00 GMT', 'Too many sign-in attempts. Try again later.'],
    [429, '-5', 'Too many sign-in attempts. Try again later.'],
    [400, null, 'Sign-in failed (HTTP 400). Please try again.'],
    [500, null, 'Sign-in failed (HTTP 500). Please try again.'],
    [502, null, 'Sign-in failed (HTTP 502). Please try again.'],
  ])('%i (Retry-After %j) → %s', (status, retryAfter, text) => {
    expect(loginErrorText(status, retryAfter)).toBe(text);
  });

  it('the 403 text names the setting', () => {
    expect(FORBIDDEN_TEXT).toContain(' APP_URL ');
    expect(FORBIDDEN_TEXT).not.toContain('NEXT_PUBLIC_APP_URL');
  });

  it.each([
    [500, 'APP_URL_NOT_SET', APP_URL_NOT_SET_TEXT],
    [500, 'APP_URL_INVALID', APP_URL_INVALID_TEXT],
    [500, 'SOMETHING_ELSE', 'Sign-in failed (HTTP 500). Please try again.'],
    [403, 'APP_URL_NOT_SET', FORBIDDEN_TEXT],
  ])('%i with code %s → its own text', (status, code, text) => {
    expect(loginErrorText(status, null, code)).toBe(text);
  });

  it('the APP_URL setup texts say what to set and that a restart is needed', () => {
    for (const t of [APP_URL_NOT_SET_TEXT, APP_URL_INVALID_TEXT]) {
      expect(t).toContain('APP_URL');
      expect(t).toContain('http://localhost:3001');
      expect(t).toContain('restart the UI');
    }
  });

  it('errorCode reads the JSON error code, null otherwise', async () => {
    expect(await errorCode(json(500, { error: 'APP_URL_NOT_SET' }))).toBe('APP_URL_NOT_SET');
    expect(await errorCode(json(500, { error: 5 }))).toBeNull();
    expect(await errorCode(new Response('<html/>', { status: 500 }))).toBeNull();
  });
});

describe('the login page on a failed sign-in', () => {
  function renderLogin() {
    render(
      <ThemeProvider attribute="class" defaultTheme="light">
        <BrandLoaderProvider><LoginPage /></BrandLoaderProvider>
      </ThemeProvider>,
    );
    return { input: screen.getByLabelText('Approver token') as HTMLInputElement, button: screen.getByRole('button', { name: 'Sign in' }) };
  }
  async function submit(answer: Response) {
    other = (url) => url.pathname === '/api/auth/login' ? answer : undefined;
    const els = renderLogin();
    const user = userEvent.setup();
    await user.type(els.input, 'tok');
    els.button.focus();
    await user.keyboard('{Enter}');
    const alert = await screen.findByRole('alert');
    return { ...els, alert };
  }

  it('401 INVALID_TOKEN → "Invalid token", field focused with its text selected, aria-invalid', async () => {
    const { input, alert } = await submit(json(401, { error: 'INVALID_TOKEN' }));
    expect(alert).toHaveTextContent(INVALID_TOKEN_TEXT);
    await waitFor(() => expect(input).toHaveFocus());
    expect(input.selectionEnd).toBe(3);
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input.getAttribute('aria-describedby')).toContain(alert.id);
  });

  it.each([
    ['403 FORBIDDEN', () => json(403, { error: 'FORBIDDEN' }), FORBIDDEN_TEXT],
    ['429 with Retry-After', () => new Response(JSON.stringify({ error: 'TOO_MANY_REQUESTS' }), { status: 429, headers: { 'retry-after': '240' } }), 'Too many sign-in attempts. Try again in 4 minutes.'],
    ['429 without Retry-After', () => json(429, { error: 'TOO_MANY_REQUESTS' }), 'Too many sign-in attempts. Try again later.'],
    ['500', () => json(500, { error: 'internal' }), 'Sign-in failed (HTTP 500). Please try again.'],
    ['500 APP_URL_NOT_SET', () => json(500, { error: 'APP_URL_NOT_SET' }), APP_URL_NOT_SET_TEXT],
    ['500 APP_URL_INVALID', () => json(500, { error: 'APP_URL_INVALID' }), APP_URL_INVALID_TEXT],
    ['400 INVALID_BODY', () => json(400, { error: 'INVALID_BODY' }), 'Sign-in failed (HTTP 400). Please try again.'],
    ['502 HTML page', () => new Response('<html>bad gateway</html>', { status: 502 }), 'Sign-in failed (HTTP 502). Please try again.'],
  ])('%s → its own message, not "Invalid token"; the token isn’t marked invalid and the button keeps focus', async (_what, answer, text) => {
    const { input, button, alert } = await submit(answer());
    expect(alert).toHaveTextContent(text);
    expect(alert).not.toHaveTextContent('Invalid token');
    expect(input).not.toHaveAttribute('aria-invalid');
    expect(input.getAttribute('aria-describedby')).toContain(alert.id);
    await waitFor(() => expect(button).not.toHaveAttribute('aria-disabled'));
    expect(button).toHaveFocus();
    expect(input.value).toBe('tok');
    expect(nav.push).not.toHaveBeenCalled();
  });
});

// ── Session ends after an unconfirmed decision ───────────────────────────────

describe('session-ended text after an earlier unconfirmed approve or reject', () => {
  it.each([
    ['Approve', 'a dropped connection', () => json(502, { error: 'GATEWAY_CONNECTION_LOST' }), 'approve'],
    ['Approve', 'a timeout', () => json(502, { error: 'GATEWAY_TIMEOUT' }), 'approve'],
    ['Reject', 'a network error', () => Promise.reject(new TypeError('Failed to fetch')), 'reject'],
    ['Reject', 'a gateway 500', () => json(500, { error: 'internal' }), 'reject'],
  ] as const)('%s ended with %s → never "nothing was sent from here"', async (button, _what, answer, word) => {
    decide = async () => answer();
    renderPanel();
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: button }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(UNCONFIRMED_TEXT);

    act(() => { markSessionEnded(); });

    const reason = dialog.querySelector('[data-blocked-reason]')!;
    expect(reason).toHaveTextContent(sessionEndedAfterUnconfirmedText(button));
    expect(reason).toHaveTextContent(`Your earlier ${word} from this panel couldn’t be confirmed`);
    expect(reason).toHaveTextContent('Sign in again and check this action.');
    expect(dialog).not.toHaveTextContent(/nothing was sent from here/i);
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
  });

  it('unconfirmed approve, then a retry refused by the UI’s 401: that retry says nothing was approved, the reason still says the earlier one is unconfirmed', async () => {
    let answer: () => Response = () => json(502, { error: 'GATEWAY_CONNECTION_LOST' });
    decide = async () => answer();
    renderPanel();
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText(UNCONFIRMED_TEXT, { exact: false });

    answer = UI_401;
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Your session ended before this was sent. Nothing was approved.');
    expect(dialog.querySelector('[data-blocked-reason]')).toHaveTextContent(sessionEndedAfterUnconfirmedText('Approve'));
    expect(dialog).not.toHaveTextContent(/nothing was sent from here/i);
  });

  it('control: a definite refusal (not unconfirmed) keeps "nothing was sent from here"', async () => {
    decide = async () => json(400, { error: 'BAD_REQUEST' });
    renderPanel();
    const dialog = await panelReady();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByRole('alert');
    act(() => { markSessionEnded(); });
    expect(dialog.querySelector('[data-blocked-reason]')).toHaveTextContent(SESSION_ENDED_TEXT);
  });
});
