import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { RunsTable } from '@/components/queue/RunsTable';
import { HistoryTable } from '@/components/history/HistoryTable';
import { fetchJson, FetchError } from '@/lib/fetchJson';

// Each test gets its own SWR cache, no dedupe window and no polling, so the
// retry click is the only thing that can trigger a second fetch.
function wrap(ui: ReactNode) {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false }}>
      {ui}
    </SWRConfig>,
  );
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', date: new Date().toUTCString() },
  });
}

const RUN = {
  id: '00000000-0000-0000-0000-000000000001',
  correlation_id: '00000000-0000-0000-0000-000000000002',
  tool_name: 'create_issue',
  actor_id: 'agent-001',
  current_state: 'pending_approval',
  risk_tier: 2,
  ttl_expires_at: null,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
  approved_by: null,
};

type Handler = (url: string) => Response;
let handlers: { runs: Handler; catalog: Handler };
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = typeof input === 'string' ? input : input.toString();
  if (url.startsWith('/api/runs')) return handlers.runs(url);
  if (url.startsWith('/api/catalog')) return handlers.catalog(url);
  throw new Error(`unexpected fetch ${url}`);
});

beforeEach(() => {
  handlers = {
    runs: () => json(200, { runs: [], next_cursor: null }),
    catalog: () => json(200, { catalog_version: 'x', tools: [] }),
  };
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

function runsCalls() {
  return fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/runs')).length;
}

describe('fetchJson', () => {
  it('throws FetchError with status and gateway error code on non-ok', async () => {
    handlers.runs = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    const err = await fetchJson('/api/runs').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchError);
    expect((err as FetchError).status).toBe(502);
    expect((err as FetchError).code).toBe('GATEWAY_UNREACHABLE');
  });

  it('returns parsed JSON on ok', async () => {
    await expect(fetchJson('/api/runs')).resolves.toEqual({ runs: [], next_cursor: null });
  });
});

describe('RunsTable error states', () => {
  it('runs 502 → error with Retry, never "Queue is clear"; Retry refetches and shows rows', async () => {
    handlers.runs = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    wrap(<RunsTable />);

    expect(await screen.findByText('Couldn’t load the approval queue.')).toBeInTheDocument();
    expect(screen.queryByText('Queue is clear')).not.toBeInTheDocument();
    expect(screen.getByText(/GATEWAY_UNREACHABLE/)).toBeInTheDocument();
    const before = runsCalls();

    handlers.runs = () => json(200, { runs: [RUN], next_cursor: null });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

    expect(await screen.findByText('create_issue')).toBeInTheDocument();
    expect(runsCalls()).toBeGreaterThan(before);
    expect(screen.queryByText('Couldn’t load the approval queue.')).not.toBeInTheDocument();
    expect(screen.queryByText('Queue is clear')).not.toBeInTheDocument();
  });

  it('empty ok response still shows "Queue is clear"', async () => {
    wrap(<RunsTable />);
    expect(await screen.findByText('Queue is clear')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('catalog 502 → its own notice with Retry; Retry refetches the catalog', async () => {
    handlers.catalog = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    wrap(<RunsTable />);

    expect(await screen.findByText('Couldn’t load the tool catalog.')).toBeInTheDocument();
    handlers.catalog = () => json(200, { catalog_version: 'x', tools: [] });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() =>
      expect(screen.queryByText('Couldn’t load the tool catalog.')).not.toBeInTheDocument());
  });
});

describe('M9: one box for one outage on the Queue', () => {
  it('catalog and queue both down: only the queue box, which says the catalog failed too; its Retry reloads both', async () => {
    handlers.runs = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    handlers.catalog = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    wrap(<RunsTable />);
    expect(await screen.findByText('Couldn’t load the approval queue. The tool catalog didn’t load either.')).toBeInTheDocument();
    expect(screen.queryByText('Couldn’t load the tool catalog.')).not.toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Retry' })).toHaveLength(1);
    const catalogCalls = () => fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/catalog')).length;
    const [runsBefore, catalogBefore] = [runsCalls(), catalogCalls()];

    // Only the queue comes back: the catalog box shows again, on its own.
    handlers.runs = () => json(200, { runs: [RUN], next_cursor: null });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('create_issue')).toBeInTheDocument();
    expect(runsCalls()).toBeGreaterThan(runsBefore);
    expect(catalogCalls()).toBeGreaterThan(catalogBefore);
    expect(await screen.findByText('Couldn’t load the tool catalog.')).toBeInTheDocument();
  });
});

describe('HistoryTable error states', () => {
  it('runs 502 → error with Retry, never "No decisions yet"; Retry recovers', async () => {
    handlers.runs = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
    wrap(<HistoryTable />);

    expect(await screen.findByText('Couldn’t load history.')).toBeInTheDocument();
    expect(screen.queryByText('No decisions yet')).not.toBeInTheDocument();

    handlers.runs = () => json(200, { runs: [{ ...RUN, current_state: 'executed' }], next_cursor: null });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('create_issue')).toBeInTheDocument();
  });
});
