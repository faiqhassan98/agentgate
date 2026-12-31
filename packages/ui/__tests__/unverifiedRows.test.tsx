import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({
  usePathname: () => '/',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { RunsTable } from '@/components/queue/RunsTable';
import { Sidebar } from '@/components/layout/Sidebar';
import { ToastProvider } from '@/components/ui/Toast';
import { hiddenCountText, uncheckedCount } from '@/components/ui/UnverifiedBanner';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Junk rows in the gateway's database (finding B): GET /runs hides the rows it
// can't verify and counts them; when it stops checking before a page is full
// the approver can continue, and the sidebar never shows a wrong exact count.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });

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

const run = (n: number) => ({
  id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`, correlation_id: `c-${n}`, tool_name: 'create_issue',
  actor_id: `agent-${n}`, current_state: 'pending_approval', risk_tier: 1, ttl_expires_at: null,
  created_at: new Date(Date.UTC(2026, 0, 1) + n * 60_000).toISOString(), target: null, verified: true,
});

let runsRes: (url: URL) => Response;
const runsCalls: URL[] = [];
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/runs') { runsCalls.push(url); return runsRes(url); }
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  runsCalls.length = 0;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

describe('hiddenCountText', () => {
  it('exact, a lower bound, or nothing', () => {
    expect(hiddenCountText({ unverified_hidden: 500, unverified_hidden_exact: true })).toBe('500');
    expect(hiddenCountText({ unverified_hidden: 20000, unverified_hidden_exact: false })).toBe('20000+');
    expect(hiddenCountText({ unverified_hidden: 0, unverified_hidden_exact: true })).toBeNull();
    expect(hiddenCountText({})).toBeNull();
    expect(hiddenCountText(undefined)).toBeNull();
  });
});

describe('Queue with rows the gateway hid', () => {
  it('says how many rows are hidden, and why', async () => {
    runsRes = () => json(200, { runs: [run(1)], next_cursor: null, unverified_hidden: 500, unverified_hidden_exact: true, scan_stopped_early: false });
    render(<Page><RunsTable /></Page>);
    const banner = await screen.findByText(/500 rows hidden from the queue/);
    expect(banner.closest('[data-unverified-banner]')).toHaveTextContent(/can’t verify them/);
    expect(document.querySelectorAll('[data-row-open]')).toHaveLength(1);
  });

  it('when the gateway stopped checking early: "Check more rows" continues from next_cursor', async () => {
    runsRes = (url) => url.searchParams.has('cursor')
      ? json(200, { runs: [run(2)], next_cursor: null, unverified_hidden: 40000, unverified_hidden_exact: true, scan_stopped_early: false })
      : json(200, { runs: [], next_cursor: 'cursor-after-20000', unverified_hidden: 20000, unverified_hidden_exact: false, scan_stopped_early: true });
    render(<Page><RunsTable /></Page>);
    expect(await screen.findByText(/20000\+ rows hidden/)).toBeInTheDocument();
    expect(document.querySelector('[data-scan-stopped]')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Check more rows' }));
    await waitFor(() => expect(document.querySelectorAll('[data-row-open]')).toHaveLength(1));
    expect(runsCalls.some(u => u.searchParams.get('cursor') === 'cursor-after-20000')).toBe(true);
  });

  it('no banner when nothing is hidden', async () => {
    runsRes = () => json(200, { runs: [run(1)], next_cursor: null, unverified_hidden: 0, unverified_hidden_exact: true, scan_stopped_early: false });
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(document.querySelectorAll('[data-row-open]')).toHaveLength(1));
    expect(document.querySelector('[data-unverified-banner]')).toBeNull();
  });
});

describe('Queue with rows the gateway has not checked yet', () => {
  it('says so apart from the hidden rows, and that runs may be missing', async () => {
    runsRes = () => json(200, { runs: [run(1)], next_cursor: null, unverified_hidden: 3, unverified_hidden_exact: false, unverified_unchecked: 12, scan_stopped_early: false });
    render(<Page><RunsTable /></Page>);
    expect(await screen.findByText(/3\+ rows hidden from the queue/)).toBeInTheDocument();
    const note = document.querySelector('[data-unchecked-note]');
    expect(note).toHaveTextContent('12 rows not yet checked by the gateway: the queue may be missing runs.');
    expect(note).toHaveAttribute('role', 'status');
  });

  it('nothing hidden yet: no warning about the database, only the note', async () => {
    runsRes = () => json(200, { runs: [run(1)], next_cursor: null, unverified_hidden: 0, unverified_hidden_exact: false, unverified_unchecked: 1, scan_stopped_early: false });
    render(<Page><RunsTable /></Page>);
    expect(await screen.findByText(/1 row not yet checked/)).toBeInTheDocument();
    expect(document.querySelector('[data-unverified-banner]')).toBeNull();
  });

  it('every row checked, or an older gateway: no note', () => {
    expect(uncheckedCount({ unverified_unchecked: 0 })).toBe(0);
    expect(uncheckedCount({ unverified_hidden: 5 })).toBe(0);
    expect(uncheckedCount(undefined)).toBe(0);
  });
});

describe('Sidebar pending count', () => {
  const queueLink = () => within(screen.getByRole('complementary', { name: 'Sidebar' })).getByRole('link', { name: /^Queue/ });

  it('"N+" when the gateway stopped checking before page 1 was full, never an exact count', async () => {
    runsRes = () => json(200, { runs: [run(1), run(2)], next_cursor: 'c', unverified_hidden: 20000, unverified_hidden_exact: false, scan_stopped_early: true });
    render(<Page><Sidebar /></Page>);
    await waitFor(() => expect(queueLink().querySelector('[data-pending-count]')).toHaveTextContent('2+'));
  });

  it('"N+" while the gateway has rows it has not checked', async () => {
    runsRes = () => json(200, { runs: [run(1), run(2)], next_cursor: null, unverified_hidden: 0, unverified_hidden_exact: false, unverified_unchecked: 4, scan_stopped_early: false });
    render(<Page><Sidebar /></Page>);
    await waitFor(() => expect(queueLink().querySelector('[data-pending-count]')).toHaveTextContent('2+'));
  });

  it('still exact when the scan finished', async () => {
    runsRes = () => json(200, { runs: [run(1), run(2)], next_cursor: null, unverified_hidden: 500, unverified_hidden_exact: true, scan_stopped_early: false });
    render(<Page><Sidebar /></Page>);
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 2 pending'));
  });
});
