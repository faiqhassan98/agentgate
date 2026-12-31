import { render, screen, waitFor, within } from '@testing-library/react';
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
import { GatewayStatusCard } from '@/components/system/GatewayStatusCard';
import { ToastProvider } from '@/components/ui/Toast';
import { runIndexVerdict } from '@/lib/system';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// The gateway's run index (docs/operations.md, "The run index"): the queue says
// when its list may be incomplete (index still being built, or rows changing
// under it), the sidebar never shows an exact count then, and the System page
// shows the index's state and any problem /ready reports.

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
let readyBody: unknown;
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/runs') return runsRes(url);
  if (url.pathname === '/api/system/status') return json(200, { health: { status: 200, body: { ok: true } }, ready: { status: 200, body: readyBody } });
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  fetchMock.mockClear();
  readyBody = { ok: true };
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

const page = (over: Record<string, unknown>) => ({
  runs: [run(1), run(2)], next_cursor: null, unverified_hidden: 0, unverified_hidden_exact: true, scan_stopped_early: false,
  incomplete: false, run_index: { state: 'ready', behind: false }, ...over,
});

describe('Queue: list served from the run index', () => {
  it('while the index is being built: says the list may be incomplete and why', async () => {
    runsRes = () => json(200, page({ incomplete: true, next_cursor: 'c1', run_index: { state: 'building', behind: true } }));
    render(<Page><RunsTable /></Page>);
    const note = await waitFor(() => { const el = document.querySelector('[data-queue-incomplete]'); expect(el).not.toBeNull(); return el!; });
    expect(note).toHaveTextContent(/may be incomplete/);
    expect(note).toHaveTextContent(/still indexing/);
    expect(note).toHaveAttribute('role', 'status');
  });

  it('rows changing under the page: says the list may be incomplete and refreshes', async () => {
    runsRes = () => json(200, page({ incomplete: true, next_cursor: 'c1' }));
    render(<Page><RunsTable /></Page>);
    const note = await waitFor(() => { const el = document.querySelector('[data-queue-incomplete]'); expect(el).not.toBeNull(); return el!; });
    expect(note).toHaveTextContent(/may be incomplete/);
    expect(note).toHaveTextContent(/changed while/);
  });

  it('a complete list: no note', async () => {
    runsRes = () => json(200, page({}));
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(document.querySelectorAll('[data-row-open]')).toHaveLength(2));
    expect(document.querySelector('[data-queue-incomplete]')).toBeNull();
  });

  it('an older gateway (no incomplete field): no note', async () => {
    runsRes = () => json(200, { runs: [run(1)], next_cursor: null, unverified_hidden: 0, unverified_hidden_exact: true, scan_stopped_early: false });
    render(<Page><RunsTable /></Page>);
    await waitFor(() => expect(document.querySelectorAll('[data-row-open]')).toHaveLength(1));
    expect(document.querySelector('[data-queue-incomplete]')).toBeNull();
  });
});

describe('Sidebar pending count when the list may be incomplete', () => {
  const queueLink = () => within(screen.getByRole('complementary', { name: 'Sidebar' })).getByRole('link', { name: /^Queue/ });

  it('"N+", never an exact count', async () => {
    runsRes = () => json(200, page({ incomplete: true, next_cursor: 'c1', run_index: { state: 'building', behind: true } }));
    render(<Page><Sidebar /></Page>);
    await waitFor(() => expect(queueLink().querySelector('[data-pending-count]')).toHaveTextContent('2+'));
  });

  it('exact when complete', async () => {
    runsRes = () => json(200, page({}));
    render(<Page><Sidebar /></Page>);
    await waitFor(() => expect(queueLink()).toHaveAccessibleName('Queue 2 pending'));
  });
});

describe('run index verdict (/ready)', () => {
  it('older gateways (no run_index) show no row', () => {
    expect(runIndexVerdict({ status: 200, body: { ok: true } })).toBeNull();
    expect(runIndexVerdict({ status: 503, body: { ok: false, reason: 'db_unavailable' } })).toBeNull();
  });

  it('ready, building, rebuilding, and each problem', () => {
    expect(runIndexVerdict({ status: 200, body: { ok: true, run_index: 'ready', run_index_problem: null } }))
      .toMatchObject({ label: 'Ready', tone: 'success' });
    const building = runIndexVerdict({ status: 200, body: { ok: true, run_index: 'building', run_index_problem: null } })!;
    expect(building).toMatchObject({ label: 'Building', tone: 'warning' });
    expect(building.detail).toMatch(/may be incomplete/);
    const rebuilding = runIndexVerdict({ status: 200, body: { ok: true, run_index: 'rebuilding', run_index_problem: null } })!;
    expect(rebuilding).toMatchObject({ label: 'Rebuilding', tone: 'warning' });
    expect(rebuilding.detail).toMatch(/earlier point/);
    const failing = runIndexVerdict({ status: 200, body: { ok: true, run_index: 'ready', run_index_problem: 'refresh_failing' } })!;
    expect(failing).toMatchObject({ label: 'Refresh failing', tone: 'warning' });
    expect(failing.detail).toMatch(/other gateway instances/);
    const over = runIndexVerdict({ status: 200, body: { ok: true, run_index: 'ready', run_index_problem: 'over_limit' } })!;
    expect(over).toMatchObject({ label: 'Over limit', tone: 'warning' });
    expect(over.detail).toMatch(/RUN_INDEX_WARN_ENTRIES/);
    expect(over.detail).toMatch(/none is dropped/);
  });

  it('unknown values from a newer gateway are shown as such, never as Ready', () => {
    const v = runIndexVerdict({ status: 200, body: { ok: true, run_index: 'sideways', run_index_problem: null } })!;
    expect(v.label).not.toBe('Ready');
    expect(v.tone).toBe('warning');
  });
});

describe('Gateway status card', () => {
  const cardRow = () => document.querySelector('[data-gateway-check="run-index"]');

  it('shows the run index state from /ready', async () => {
    readyBody = { ok: true, run_index: 'building', run_index_problem: null };
    render(<Page><GatewayStatusCard /></Page>);
    await waitFor(() => expect(cardRow()).toHaveTextContent('Building'));
    expect(cardRow()).toHaveTextContent('Run index');
  });

  it('no run index row for an older gateway', async () => {
    render(<Page><GatewayStatusCard /></Page>);
    await waitFor(() => expect(document.querySelector('[data-gateway-check="/ready"]')).toHaveTextContent('Ready'));
    expect(cardRow()).toBeNull();
  });
});
