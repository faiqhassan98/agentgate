import { render, screen, waitFor, within, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({
  usePathname: () => mockPath,
  useRouter: () => ({ push: vi.fn() }),
}));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));
let mockPath = '/';

import { RunsTable } from '@/components/queue/RunsTable';
import { AUTO_CLOSE_MS, quorumText } from '@/components/queue/ActionDetailPanel';
import { RunRow } from '@/components/queue/RunRow';
import { HistoryTable } from '@/components/history/HistoryTable';
import { Sidebar, PENDING_COUNT_REFRESH_MS } from '@/components/layout/Sidebar';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { pollTick } from './helpers/poll';

// Step 2: queue rows, reusable states, the sidebar count and the decision panel.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

// One run of the queue's 5 s poll.
const refreshQueue = pollTick;
function Refresher() {
  return null;
}

function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <Refresher />
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Pending approvals</h1>
        {children}
      </ToastProvider>
    </SWRConfig>
  );
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', date: new Date().toUTCString() },
  });
}

const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();

interface FakeRun {
  id: string; correlation_id: string; tool_name: string; actor_id: string; current_state: string;
  risk_tier: 1 | 2 | 3; ttl_expires_at: string | null; created_at: string;
  quorum_threshold?: number; votes_so_far?: number; target: string | null;
}

function run(n: number, over: Partial<FakeRun> = {}): FakeRun {
  return {
    id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`,
    correlation_id: `c-${n}`,
    tool_name: 'create_pull_request',
    actor_id: `agent-0${n}`,
    current_state: 'pending_approval',
    risk_tier: 2,
    ttl_expires_at: iso(5 * 60_000),
    created_at: iso(-60_000 + n),
    target: 'acme/widgets',
    ...over,
  };
}

const CATALOG = {
  catalog_version: 'v1',
  tools: [
    { name: 'create_pull_request', action_class: 'write', risk_tier: 2, schema: { type: 'object', properties: { title: { type: 'string' } } } },
    { name: 'close_issue', action_class: 'destructive', risk_tier: 3, schema: { type: 'object', properties: { number: { type: 'number' } } } },
  ],
};

function detailFor(r: FakeRun, over: Record<string, unknown> = {}) {
  const cls = CATALOG.tools.find(t => t.name === r.tool_name)?.action_class ?? 'write';
  return {
    payload: r.tool_name === 'close_issue' ? { number: 57 } : { title: 'fix: retry' },
    binding_hash: 'a'.repeat(64), catalog_version: 'v1',
    tool_name: r.tool_name, action_class: cls, actor_id: r.actor_id, ttl_expires_at: r.ttl_expires_at,
    ...(r.quorum_threshold && r.quorum_threshold > 1
      ? { quorum_threshold: r.quorum_threshold, votes_so_far: r.votes_so_far ?? 0, voted_approver_ids: [], has_voted: false }
      : {}),
    ...over,
  };
}

const VERDICTS = [
  { rule: 'circuitBreaker', outcome: 'allow' },
  { rule: 'actionClass', outcome: 'escalate', reason: 'ESCALATED_WRITE_ACTION' },
  { rule: 'resourceAllowlist', outcome: 'allow' },
];

function escalatedEvents(corr: string, metadata: Record<string, unknown> = { from: 'proposed', to: 'pending_approval', reason: 'ESCALATED_WRITE_ACTION', policy: VERDICTS }) {
  return [
    { seq_no: 1, event_type: 'proposed', actor_id: 'agent', tool_name: 't', payload_redacted: null, metadata: {}, created_at: iso(-60_000), action_run_id: corr },
    { seq_no: 2, event_type: 'escalated', actor_id: 'agent', tool_name: 't', payload_redacted: null, metadata, created_at: iso(-60_000) },
  ];
}

let queue: FakeRun[];
let nextCursor: string | null;
let runsResponse: (() => Response) | null;
let audit: Record<string, unknown[] | 'fail'>;
let detailOver: Record<string, Record<string, unknown>>;
let decide: ((kind: 'approve' | 'reject', corr: string) => Promise<Response>) | null;

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, CATALOG);
  if (url.pathname === '/api/runs') return runsResponse ? runsResponse() : json(200, { runs: queue, next_cursor: nextCursor });
  if (url.pathname === '/api/audit') {
    const events = audit[url.searchParams.get('correlation_id') ?? ''] ?? [];
    return events === 'fail' ? json(500, { error: 'internal' }) : json(200, { events, next_cursor: null });
  }
  const m = /^\/api\/approval\/([^/]{1,64})\/(detail|approve|reject)$/.exec(url.pathname);
  if (m) {
    const corr = decodeURIComponent(m[1]!);
    if (m[2] === 'detail') {
      const r = queue.find(q => q.correlation_id === corr);
      return r ? json(200, detailFor(r, detailOver[corr])) : json(404, { error: 'NOT_FOUND' });
    }
    if (decide) return decide(m[2] as 'approve' | 'reject', corr);
    return json(200, { status: m[2] === 'approve' ? 'approved' : 'rejected' });
  }
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  mockPath = '/';
  queue = [run(1), run(2, { target: null }), run(3, { quorum_threshold: 2, votes_so_far: 1 })];
  nextCursor = null;
  runsResponse = null;
  audit = { 'c-1': escalatedEvents('c-1'), 'c-2': escalatedEvents('c-2'), 'c-3': escalatedEvents('c-3') };
  detailOver = {};
  decide = null;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

const rowOf = (corr: string) => document.querySelector(`[data-row-open="${corr}"]`)!.closest('tr')!;
const rowOrder = () => [...document.querySelectorAll('[data-row-open]')].map(b => b.getAttribute('data-row-open'));

async function openRun(user: ReturnType<typeof userEvent.setup>, n: number, tool = 'create_pull_request') {
  await user.click(await screen.findByRole('button', { name: `Open ${tool} requested by agent-0${n}` }));
  const dialog = await screen.findByRole('dialog', { name: tool });
  await within(dialog).findByText(/Approving lets/);
  return dialog;
}

// ---------------------------------------------------------------------------

describe('queue rows', () => {
  it('show tool, action class (from the catalog), agent, target, risk, time left and votes', async () => {
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(rowOrder()).toHaveLength(3));
    const r1 = rowOf('c-1');
    expect(r1).toHaveTextContent('create_pull_request');
    expect(within(r1).getByText('write')).toBeInTheDocument();
    expect(r1).toHaveTextContent('agent-01');
    expect(r1).toHaveTextContent('acme/widgets');
    expect(r1).toHaveTextContent('Medium');
    expect(r1.querySelector('[data-ttl="ok"]')).not.toBeNull();
    expect(r1).toHaveTextContent(/[45]m \d\ds/);
    // No target: a dash, not a guess.
    expect(within(rowOf('c-2')).getByLabelText('Not available')).toHaveTextContent('—');
    expect(rowOf('c-3')).toHaveTextContent('1/2 votes');
  });

  it('stack into labelled cards on narrow screens (same markup, one row per run)', async () => {
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(rowOrder()).toHaveLength(3));
    expect(document.querySelector('[data-stack]')).not.toBeNull();
    const labels = [...rowOf('c-1').querySelectorAll('td[data-label]')].map(td => td.getAttribute('data-label'));
    expect(labels).toEqual(['Agent', 'Target', 'Risk', 'Time left', 'Votes']);
    expect(rowOf('c-1').querySelector('td[data-label="Agent"]')!.className).toContain('max-md:before:content-[attr(data-label)]');
  });

  it.each([
    ['low (under 2 minutes)', 90_000, 'low', /low/],
    ['expired', -1000, 'expired', /Expired/],
  ])('time left %s is written out, not colour only', (_label, ms, state, text) => {
    render(
      <table><tbody>
        <RunRow
          run={run(9, { ttl_expires_at: iso(ms) })}
          serverDate={null} fetchStart={0} clientReceiveTime={0} isSelected={false} onClick={() => {}}
        />
      </tbody></table>,
    );
    const ttl = document.querySelector(`[data-ttl="${state}"]`)!;
    expect(ttl).not.toBeNull();
    expect(ttl.textContent).toMatch(text);
  });
});

describe('error states', () => {
  it.each(['GATEWAY_UNREACHABLE', 'GATEWAY_TIMEOUT'])('%s → distinct "gateway unreachable" state with Retry', async (code) => {
    runsResponse = () => json(502, { error: code });
    render(<Page><RunsTable /></Page>);
    const alert = await screen.findByText("Can’t reach the Pactra gateway");
    const box = alert.closest('[role="alert"]')!;
    expect(box).toHaveAttribute('data-error-kind', 'unreachable');
    expect(box).toHaveTextContent('Couldn’t load the approval queue.');
    expect(within(box as HTMLElement).getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(screen.queryByText('Queue is clear')).not.toBeInTheDocument();
  });

  it('a gateway error that is not an outage keeps the ordinary error state', async () => {
    runsResponse = () => json(500, { error: 'internal' });
    render(<Page><RunsTable /></Page>);
    const title = await screen.findByText('Couldn’t load the approval queue.');
    expect(title.closest('[role="alert"]')).toHaveAttribute('data-error-kind', 'error');
    expect(screen.queryByText("Can’t reach the Pactra gateway")).not.toBeInTheDocument();
  });

  it('is reusable: History gets the same unreachable state', async () => {
    runsResponse = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    render(<Page><HistoryTable /></Page>);
    expect(await screen.findByText("Can’t reach the Pactra gateway")).toBeInTheDocument();
    expect(screen.getByText('Couldn’t load history.')).toBeInTheDocument();
  });
});

describe('sidebar pending count', () => {
  function renderSidebar() {
    return render(<SWRConfig value={SWR_TEST_CONFIG}><ToastProvider><Sidebar /></ToastProvider></SWRConfig>);
  }
  const queueLink = () => within(screen.getByRole('complementary', { name: 'Sidebar' })).getByRole('link', { name: /^Queue/ });

  it('exact when the queue fits on one page', async () => {
    renderSidebar();
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3 pending'));
    expect(queueLink().querySelector('[data-pending-count]')).toHaveTextContent('3');
  });

  it('"25+" when there are more pages', async () => {
    queue = Array.from({ length: 25 }, (_, i) => run(i + 10));
    nextCursor = 'more';
    renderSidebar();
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 25+ pending'));
    expect(queueLink().querySelector('[data-pending-count]')).toHaveTextContent('25+');
  });

  it('shows nothing on error rather than a guess', async () => {
    runsResponse = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    renderSidebar();
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).startsWith('/api/runs'))).toBe(true));
    expect(queueLink()).toHaveAccessibleName('Queue');
    expect(queueLink().querySelector('[data-pending-count]')).toBeNull();
  });

  it(`refreshes every ${PENDING_COUNT_REFRESH_MS / 1000}s on any page`, async () => {
    mockPath = '/history';
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    renderSidebar();
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3 pending'));
    queue = [run(1)];
    await act(async () => { await vi.advanceTimersByTimeAsync(PENDING_COUNT_REFRESH_MS + 100); });
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 1 pending'));
  });
});

describe('sidebar pending count when a refresh fails', () => {
  const queueLink = () => within(screen.getByRole('complementary', { name: 'Sidebar' })).getByRole('link', { name: /^Queue/ });

  it('keeps the last count, marked "?" and "not up to date", until a refresh succeeds', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    render(<SWRConfig value={SWR_TEST_CONFIG}><ToastProvider><Sidebar /></ToastProvider></SWRConfig>);
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3 pending'));

    runsResponse = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    await act(async () => { await vi.advanceTimersByTimeAsync(PENDING_COUNT_REFRESH_MS + 100); });
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3? pending, not up to date'));
    const badge = queueLink().querySelector('[data-pending-count]')!;
    expect(badge).toHaveAttribute('data-stale');
    expect(badge).toHaveAttribute('title', 'Not up to date: the last refresh failed');

    // SWR's own interval pauses while a key is failing; the count keeps polling at its usual pace anyway.
    runsResponse = null;
    await pollTick();
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3 pending'));
    expect(queueLink().querySelector('[data-pending-count]')).not.toHaveAttribute('data-stale');
  });
});

describe('the open panel while the queue refreshes', () => {
  it('says when its run\'s status can\'t be refreshed; Approve and Reject still work', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    expect(dialog.querySelector('[data-refresh-failed]')).toBeNull();

    runsResponse = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    await refreshQueue();
    const notice = await waitFor(() => { const el = dialog.querySelector('[data-refresh-failed]'); expect(el).not.toBeNull(); return el!; });
    expect(notice).toHaveTextContent("Couldn’t refresh this action’s status, so it may have changed. Approve and Reject still check with the gateway.");
    expect(notice.closest('[data-panel-live]')).not.toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled();

    runsResponse = null;
    await refreshQueue();
    await waitFor(() => expect(dialog.querySelector('[data-refresh-failed]')).toBeNull());
  });

  it('announces a change in votes made by someone else', async () => {
    queue[2] = run(3, { quorum_threshold: 3, votes_so_far: 1 });
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 3);
    expect(dialog.querySelector('[data-vote-news]')).toBeNull();

    queue[2] = run(3, { quorum_threshold: 3, votes_so_far: 2 });
    await refreshQueue();
    await waitFor(() => expect(dialog.querySelector('[data-vote-news]')).toHaveTextContent('Votes now 2 of 3.'));
    expect(dialog.querySelector('[data-vote-news]')!.closest('[data-panel-live]')).not.toBeNull();
  });
});

describe('decision panel', () => {
  it('sections in order, then Reject and Approve fixed in the footer', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 3);
    const order = [...dialog.querySelectorAll('[data-section]')].map(s => s.getAttribute('data-section'));
    expect(order).toEqual(['approve', 'why', 'payload', 'hash', 'quorum', 'note']);
    // The footer sits after the scrolling body, outside it.
    const body = dialog.querySelector('.overflow-y-auto')!;
    const approve = within(dialog).getByRole('button', { name: 'Approve' });
    expect(body.contains(approve)).toBe(false);
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeInTheDocument();
  });

  it('says what approving will do, from real fields', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    expect(dialog.querySelector('[data-approve-sentence]')!.textContent!.replace(/\s+/g, ' ')).toBe(
      'Approving lets agent-01 run create_pull_request, a write action on acme/widgets, with exactly the payload below.',
    );
  });

  it('C4: the target is one box, so a target that fits on a line never splits at a hyphen', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    const target = dialog.querySelector('[data-approve-target]') as HTMLElement;
    expect(target).toHaveTextContent('acme/widgets');
    expect(target.className).toMatch(/\binline-block\b/);
    expect(target.className).toContain('max-w-full');
  });

  it('without a target the sentence leaves it out', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 2);
    expect(dialog.querySelector('[data-approve-sentence]')!.textContent).not.toMatch(/ on /);
  });

  it('quorum: votes so far, and whether I voted (from has_voted)', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    let dialog = await openRun(user, 3);
    expect(dialog).toHaveTextContent('1 of 2 votes');
    expect(dialog).toHaveTextContent("You haven’t voted");
    expect(dialog.querySelector('[data-approve-sentence]')).toHaveTextContent('It has 1 of 2 approvals. Yours would complete it.');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

    detailOver['c-3'] = { has_voted: true, voted_approver_ids: ['approver-001'] };
    dialog = await openRun(user, 3);
    expect(dialog).toHaveTextContent("You’ve voted");
    expect(within(dialog).getByRole('button', { name: 'Vote recorded' })).toBeDisabled();
  });

  // M4: from the current count; never "the first" once someone has approved.
  it.each([
    [2, 0, false, 'It needs 2 approvals from different approvers. Yours would be the first.'],
    [2, 1, false, 'It has 1 of 2 approvals. Yours would complete it.'],
    [2, 2, false, 'It already has 2 of 2 approvals.'],
    [3, 0, false, 'It needs 3 approvals from different approvers. Yours would be the first.'],
    [3, 1, false, 'It has 1 of 3 approvals. Yours would be approval 2 of 3.'],
    [3, 2, false, 'It has 2 of 3 approvals. Yours would complete it.'],
    // Voted: the count includes my vote (0 = the count hasn't caught up yet).
    [2, 0, true, 'You’ve approved. It needs 1 more approval, from another approver.'],
    [2, 1, true, 'You’ve approved. It needs 1 more approval, from another approver.'],
    [2, 2, true, 'You’ve approved. It has the 2 approvals it needs.'],
    [3, 0, true, 'You’ve approved. It needs 2 more approvals, from other approvers.'],
    [3, 1, true, 'You’ve approved. It needs 2 more approvals, from other approvers.'],
    [3, 2, true, 'You’ve approved. It needs 1 more approval, from another approver.'],
  ])('quorum %i with %i votes so far (voted: %s): "%s"', (quorum, votes, voted, text) => {
    expect(quorumText(quorum, votes, voted)).toBe(text);
    if (votes > 0) expect(quorumText(quorum, votes, voted)).not.toMatch(/first/);
  });

  it('why it was escalated, with the per-rule verdicts collapsed, in stored order, as text', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    const why = dialog.querySelector('[data-section="why"]')!;
    await waitFor(() => expect(why).toHaveTextContent('It is a write action. Writes always need a human approval.'));
    expect(why).toHaveTextContent('ESCALATED_WRITE_ACTION');
    const details = why.querySelector<HTMLDetailsElement>('[data-policy-verdicts]')!;
    expect(details.open).toBe(false);
    expect(details.querySelector('summary')).toHaveTextContent('Policy engine · 3 rules, in order');
    const rows = [...details.querySelectorAll('[data-verdict]')];
    expect(rows.map(r => r.getAttribute('data-verdict'))).toEqual(['circuitBreaker', 'actionClass', 'resourceAllowlist']);
    expect(rows.map(r => within(r as HTMLElement).getByText(/^(Allow|Escalate|Block)$/).textContent)).toEqual(['Allow', 'Escalate', 'Allow']);
  });

  it('no stored verdicts → no policy section', async () => {
    audit['c-1'] = escalatedEvents('c-1', { reason: 'ESCALATED_PII_OUT_OF_SCOPE' });
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    await waitFor(() => expect(dialog).toHaveTextContent('personal data'));
    expect(dialog.querySelector('[data-policy-verdicts]')).toBeNull();
  });

  it('if the reason fails to load, approving still works', async () => {
    audit['c-1'] = 'fail';
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    expect(await within(dialog).findByText("Couldn’t load the escalation reason.")).toBeInTheDocument();
    const approve = within(dialog).getByRole('button', { name: 'Approve' });
    expect(approve).toBeEnabled();
    await user.click(approve);
    expect(await within(dialog).findByText('Approved')).toBeInTheDocument();
  });

  it('destructive: marked panel, danger Approve gated by type-to-confirm', async () => {
    queue = [run(1, { tool_name: 'close_issue', risk_tier: 3 })];
    audit['c-1'] = escalatedEvents('c-1', { reason: 'ESCALATED_DESTRUCTIVE_ACTION', policy: [] });
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1, 'close_issue');
    expect(dialog).toHaveAttribute('data-tone', 'danger');
    expect(within(dialog).getByText('Destructive')).toBeInTheDocument();
    const approve = within(dialog).getByRole('button', { name: 'Approve' });
    expect(approve).toHaveAttribute('data-variant', 'danger');
    expect(approve).toBeDisabled();
    expect(dialog.querySelector('[data-panel-footer] [data-destructive-confirm]')).not.toBeNull();
    await user.type(within(dialog).getByLabelText(/type the tool name/i), 'close_issue');
    expect(approve).toBeEnabled();
  });

  it('expired: both buttons disabled and it says why', async () => {
    queue = [run(1, { ttl_expires_at: iso(-5000) })];
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeDisabled();
    expect(dialog.querySelector('[data-blocked-reason]')).toHaveTextContent(/Time ran out at .+\. This action can’t be approved or rejected now\./);
  });

  it('decided elsewhere: the panel stays open, keeps typed text, says what happened; rows keep their order', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(rowOrder()).toEqual(['c-1', 'c-2', 'c-3']));
    const dialog = await openRun(user, 2);
    await user.type(within(dialog).getByLabelText('Rejection note (optional)'), 'wrong repo');

    queue = queue.filter(r => r.correlation_id !== 'c-2').concat(run(4));
    audit['c-2'] = [...escalatedEvents('c-2'),
      { seq_no: 3, event_type: 'rejected', actor_id: 'approver-002', tool_name: 't', payload_redacted: null, metadata: { reason: 'REJECTED_BY_APPROVER' }, created_at: iso(0) }];
    await act(async () => { await refreshQueue(); });

    await waitFor(() => expect(rowOrder()).toEqual(['c-1', 'c-3', 'c-4']));
    const notice = await within(dialog).findByText(/Rejected by approver-002 at/);
    expect(notice.closest('[data-decided-elsewhere]')).not.toBeNull();
    expect(screen.getByRole('dialog', { name: 'create_pull_request' })).toBe(dialog);
    expect(within(dialog).getByLabelText('Rejection note (optional)')).toHaveValue('wrong repo');
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeDisabled();
  });

  it('an approve answered with STATE_CONFLICT shows the outcome instead of a bare error', async () => {
    decide = async () => json(409, { error: 'STATE_CONFLICT' });
    audit['c-1'] = [...escalatedEvents('c-1'),
      { seq_no: 3, event_type: 'approved', actor_id: 'approver-002', tool_name: 't', payload_redacted: null, metadata: {}, created_at: iso(0) }];
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByText(/Approved by approver-002 at/)).toBeInTheDocument();
    expect(within(dialog).getByRole('alert')).toHaveTextContent('This run is no longer pending.');
  });

  it('an approve that committed but was answered 503 shows the real outcome after a retry, not an error', async () => {
    // The gateway applied the approval, then lost its database connection
    // before answering. The retry finds the run no longer pending.
    let calls = 0;
    decide = async () => {
      calls += 1;
      return calls === 1 ? json(503, { error: 'UNAVAILABLE' }) : json(409, { error: 'INVALID_TRANSITION' });
    };
    audit['c-1'] = [...escalatedEvents('c-1'),
      { seq_no: 3, event_type: 'approved', actor_id: 'approver-001', tool_name: 't', payload_redacted: null, metadata: {}, created_at: iso(0) }];
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);

    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Couldn’t confirm the request.');
    // The queue read still showed the run as pending, so the approver tries again.
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));

    const notice = await within(dialog).findByText(/Approved by approver-001 at/);
    expect(notice.closest('[data-decided-elsewhere]')).not.toBeNull();
    expect(calls).toBe(2);
    expect(within(dialog).queryByRole('alert')).toBeNull();
    expect(dialog).not.toHaveTextContent('This run is no longer pending.');
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeDisabled();
  });

  it('an approve answered with APPROVAL_EXPIRED says so in plain words and disables both buttons', async () => {
    decide = async () => json(409, { error: 'APPROVAL_EXPIRED' });
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    const dialog = await openRun(user, 1);
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Time ran out before the gateway received this. Nothing was approved.');
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeDisabled();
  });

  describe('"decided elsewhere" never shows after my own decision here', () => {
    it.each(['approve', 'reject'] as const)('%s: the queue drops the run while my request is in flight', async (kind) => {
      let answer!: () => void;
      decide = (k) => new Promise<Response>(resolve => {
        answer = () => resolve(json(200, { status: k === 'approve' ? 'approved' : 'rejected' }));
      });
      const user = userEvent.setup();
      render(<Page><RunsTable /></Page>);
      const dialog = await openRun(user, 1);

      await user.click(within(dialog).getByRole('button', { name: kind === 'approve' ? 'Approve' : 'Reject' }));
      await within(dialog).findByRole('button', { name: kind === 'approve' ? 'Approving…' : 'Rejecting…' });

      // The decision lands on the server and the queue refresh sees it first.
      queue = queue.filter(r => r.correlation_id !== 'c-1');
      audit['c-1'] = [...escalatedEvents('c-1'),
        { seq_no: 3, event_type: kind === 'approve' ? 'approved' : 'rejected', actor_id: 'approver-001', tool_name: 't', payload_redacted: null, metadata: {}, created_at: iso(0) }];
      await act(async () => { await refreshQueue(); });
      await waitFor(() => expect(rowOrder()).not.toContain('c-1'));
      expect(dialog.querySelector('[data-decided-elsewhere]')).toBeNull();

      await act(async () => { answer(); });
      expect(await within(dialog).findByText(kind === 'approve' ? 'Approved' : 'Rejected')).toBeInTheDocument();
      // And later refreshes don't bring it back either.
      await act(async () => { await refreshQueue(); });
      expect(dialog.querySelector('[data-decided-elsewhere]')).toBeNull();
      expect(dialog).not.toHaveTextContent('No longer pending');
    });
  });
});

describe('the list updates straight after a decision made in the panel', () => {
  // The queue polls every 5s and the sidebar every 15s. Those timers are
  // swallowed here (recorded, never run), so any update must come from the
  // panel's own refresh. Testing Library needs real short timers, so only the
  // poll delays (and, where asked, the 1.2s auto-close) are held back.
  const QUEUE_POLL_MS = 5000;
  let held: number[];
  let spy: { mockRestore: () => void } | null = null;
  afterEach(() => { spy?.mockRestore(); spy = null; });

  function setup({ holdAutoClose = true } = {}) {
    held = [];
    const realSetTimeout = globalThis.setTimeout;
    const hold = new Set([QUEUE_POLL_MS, PENDING_COUNT_REFRESH_MS, ...(holdAutoClose ? [AUTO_CLOSE_MS] : [])]);
    spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number, ...rest: unknown[]) => {
      if (ms !== undefined && hold.has(ms)) { held.push(ms); return 0 as unknown as ReturnType<typeof setTimeout>; }
      return realSetTimeout(fn, ms, ...rest);
    }) as typeof setTimeout);
    const user = userEvent.setup();
    render(<Page><Sidebar /><RunsTable /></Page>);
    return user;
  }
  const queueLink = () => within(screen.getByRole('complementary', { name: 'Sidebar' })).getByRole('link', { name: /^Queue/ });
  const runsCalls = () => fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/runs')).length;
  const removeOnDecide = (status: number, body: (k: 'approve' | 'reject') => unknown) => {
    decide = async (k, corr) => {
      queue = queue.filter(r => r.correlation_id !== corr);
      return json(status, body(k));
    };
  };

  it.each(['approve', 'reject'] as const)('%s: the row and the sidebar count update without the poll timer', async (kind) => {
    removeOnDecide(200, k => ({ status: k === 'approve' ? 'approved' : 'rejected' }));
    const user = setup();
    await waitFor(() => expect(rowOrder()).toEqual(['c-1', 'c-2', 'c-3']));
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 3 pending'));
    const dialog = await openRun(user, 2);
    const before = runsCalls();

    await user.click(within(dialog).getByRole('button', { name: kind === 'approve' ? 'Approve' : 'Reject' }));
    await within(dialog).findByText(kind === 'approve' ? 'Approved' : 'Rejected');

    await waitFor(() => expect(rowOrder()).toEqual(['c-1', 'c-3']));
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 2 pending'));
    expect(runsCalls()).toBeGreaterThan(before);
    // Both polls were scheduled and none ran: the refresh did this.
    expect(held).toContain(QUEUE_POLL_MS);
    expect(held).toContain(PENDING_COUNT_REFRESH_MS);
    // Still the success state, never "decided elsewhere".
    expect(screen.getByRole('dialog', { name: 'create_pull_request' })).toBe(dialog);
    expect(dialog.querySelector('[data-success]')).not.toBeNull();
    expect(dialog.querySelector('[data-decided-elsewhere]')).toBeNull();
  });

  it('a 202 quorum vote does not refresh the list', async () => {
    queue = [run(1, { quorum_threshold: 2, votes_so_far: 0 })];
    decide = async () => json(202, { status: 'pending', votes_so_far: 1, quorum_threshold: 2 });
    const user = setup();
    const dialog = await openRun(user, 1);
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 1 pending'));
    const before = runsCalls();
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByText(/Your vote recorded/);
    expect(runsCalls()).toBe(before);
  });

  it('when the gateway says the run is no longer pending, the list refreshes too', async () => {
    removeOnDecide(409, () => ({ error: 'STATE_CONFLICT' }));
    const user = setup();
    await waitFor(() => expect(rowOrder()).toEqual(['c-1', 'c-2', 'c-3']));
    const dialog = await openRun(user, 1);
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await within(dialog).findByRole('alert');
    await waitFor(() => expect(rowOrder()).toEqual(['c-2', 'c-3']));
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 2 pending'));
    // Here it really was decided elsewhere, so the panel says so and stays open.
    expect(dialog.querySelector('[data-decided-elsewhere]')).not.toBeNull();
  });

  describe('focus after the auto-close, when the opening row has gone', () => {
    it.each([
      ['a middle row', ['c-1', 'c-2', 'c-3'], 2, 'c-3'],
      ['the last row', ['c-1', 'c-2', 'c-3'], 3, 'c-2'],
      ['the only row', ['c-1'], 1, null],
    ] as const)('%s → the row that took its place (else the heading)', async (_label, ids, n, expected) => {
      queue = ids.map(id => run(Number(id.slice(2))));
      removeOnDecide(200, () => ({ status: 'approved' }));
      const user = setup({ holdAutoClose: false });
      await waitFor(() => expect(rowOrder()).toEqual([...ids]));
      const dialog = await openRun(user, n);
      await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
      await within(dialog).findByText('Approved');
      await waitFor(() => expect(rowOrder()).not.toContain(`c-${n}`));

      // The real 1.2s auto-close, then the 250ms close animation.
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'create_pull_request' })).toBeNull(), { timeout: 3000 });
      if (expected) expect(document.activeElement).toHaveAttribute('data-row-open', expected);
      else expect(document.activeElement).toHaveAttribute('id', PAGE_HEADING_ID);
    });
  });
});
