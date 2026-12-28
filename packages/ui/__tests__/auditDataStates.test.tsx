import { render, screen, fireEvent, waitFor, act, within } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';
import { HistoryDetailPanel } from '@/components/history/HistoryDetailPanel';
import type { HistoryRun } from '@/components/history/HistoryTable';
import { ChainStatusBanner } from '@/components/audit/ChainStatusBanner';
import { AuditTable } from '@/components/audit/AuditTable';
import { AuditFilters, TEXT_FILTER_DEBOUNCE_MS } from '@/components/audit/AuditFilters';
import { pollTick, leaveTable } from './helpers/poll';

// AuditFilters reads ?correlation_id= from the URL.
let mockSearch = '';
vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(mockSearch),
  usePathname: () => '/audit',
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

// Own SWR cache per test, no dedupe, no polling, no automatic retry.
const SWR_TEST_CONFIG = {
  provider: () => new Map(),
  dedupingInterval: 0,
  refreshInterval: 0,
  shouldRetryOnError: false,
};
function Wrapper({ children }: { children: ReactNode }) {
  return <SWRConfig value={SWR_TEST_CONFIG}>{children}</SWRConfig>;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

type Handler = (url: URL) => Response | Promise<Response>;
let handler: Handler;
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(typeof input === 'string' ? input : input.toString(), 'http://localhost');
  return handler(url);
});

beforeEach(() => {
  handler = (url) => { throw new Error(`unexpected fetch ${url.toString()}`); };
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

function calls(): URL[] {
  return fetchMock.mock.calls.map(([u]) => new URL(String(u), 'http://localhost'));
}

/** Records every text the container ever shows, so a test can assert something never appeared. */
function watchText(container: HTMLElement): string[] {
  const seen: string[] = [container.textContent ?? ''];
  const obs = new MutationObserver(() => { seen.push(container.textContent ?? ''); });
  obs.observe(container, { subtree: true, childList: true, characterData: true });
  return seen;
}

// ---------------------------------------------------------------------------
// Item 2 — History detail: every event of the selected run, payload from it
// ---------------------------------------------------------------------------

const RUN_A_ID = '00000000-0000-4000-8000-00000000000a';
const RUN_B_ID = '00000000-0000-4000-8000-00000000000b';

function run(correlationId: string): HistoryRun {
  return {
    id: correlationId,
    correlation_id: correlationId,
    tool_name: 'create_issue',
    actor_id: 'agent-001',
    current_state: 'executed',
    risk_tier: 2,
    ttl_expires_at: null,
    created_at: '2026-01-01T00:00:00.000Z',
    updated_at: '2026-01-01T00:01:00.000Z',
    approved_by: 'approver-001',
  };
}

function ev(seq: number, type: string, payload: Record<string, unknown> | null = null) {
  return {
    seq_no: seq, event_type: type, actor_id: 'agent-001', tool_name: 'create_issue',
    payload_redacted: payload, created_at: '2026-01-01T00:00:00.000Z',
  };
}

describe('HistoryDetailPanel audit trail', () => {
  it("loads every page for the run, shows that run's payload, and clears it on run change", async () => {
    handler = (url) => {
      expect(url.pathname).toBe('/api/audit');
      const id = url.searchParams.get('correlation_id');
      const cursor = url.searchParams.get('cursor');
      if (id === RUN_A_ID && !cursor) {
        return json(200, { events: [ev(1, 'proposed', { title: 'payload-of-A' })], next_cursor: 'page2' });
      }
      if (id === RUN_A_ID && cursor === 'page2') {
        return json(200, { events: [ev(5, 'executed')], next_cursor: null });
      }
      if (id === RUN_B_ID) {
        return json(200, { events: [ev(2, 'proposed', { title: 'payload-of-B' })], next_cursor: null });
      }
      throw new Error(`unexpected ${url.toString()}`);
    };

    const { rerender } = render(
      <HistoryDetailPanel run={run(RUN_A_ID)} isOpen onClose={() => {}} />, { wrapper: Wrapper },
    );

    await screen.findByText(/payload-of-A/);
    // Second page was followed: its event is in the timeline.
    expect(screen.getByText('Executed', { selector: '[data-step-title]' })).toBeInTheDocument();
    expect(calls().filter(u => u.searchParams.get('correlation_id') === RUN_A_ID)).toHaveLength(2);

    rerender(<HistoryDetailPanel run={run(RUN_B_ID)} isOpen onClose={() => {}} />);
    // A's payload is gone immediately, before B's data arrives.
    expect(screen.queryByText(/payload-of-A/)).not.toBeInTheDocument();
    await screen.findByText(/payload-of-B/);
    expect(screen.queryByText(/payload-of-A/)).not.toBeInTheDocument();
  });

  it('failed load → error with Retry, never "No audit events" or an endless loading line', async () => {
    let fail = true;
    handler = () => fail
      ? json(502, { error: 'GATEWAY_UNREACHABLE' })
      : json(200, { events: [ev(1, 'proposed', { title: 'after-retry' })], next_cursor: null });

    render(<HistoryDetailPanel run={run(RUN_A_ID)} isOpen onClose={() => {}} />, { wrapper: Wrapper });

    await screen.findByText("Couldn’t load this run’s audit trail.");
    expect(screen.getByText(/GATEWAY_UNREACHABLE \(HTTP 502\)/)).toBeInTheDocument();
    expect(screen.queryByText('No audit events found.')).not.toBeInTheDocument();
    expect(screen.queryByText(/Loading from audit log/)).not.toBeInTheDocument();

    fail = false;
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByText(/after-retry/);
    expect(screen.queryByText("Couldn’t load this run’s audit trail.")).not.toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// Item 3 — Chain banner
// ---------------------------------------------------------------------------

const CHAIN_OK = {
  head_seq_no: 42, head_event_hash: 'h', head_event_type: 'approved', head_created_at: null,
  head_matches_events_table: true, checked_at: '2026-01-01T00:00:00.000Z',
  note: 'lightweight check only — run verify-chain CLI for full integrity verification',
};

describe('ChainStatusBanner', () => {
  it('non-ok (502) → "Chain status unavailable" with Retry, never FAILED; Retry recovers', async () => {
    let fail = true;
    handler = () => fail ? json(502, { error: 'GATEWAY_UNREACHABLE' }) : json(200, CHAIN_OK);
    render(<ChainStatusBanner />, { wrapper: Wrapper });

    await screen.findByText('Chain status unavailable');
    expect(screen.queryByText(/FAILED/)).not.toBeInTheDocument();

    fail = false;
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByText(/Head check passed at seq #42/);
  });

  it('401 → unavailable, not FAILED', async () => {
    handler = () => json(401, { error: 'UNAUTHORIZED' });
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText('Chain status unavailable');
    expect(screen.queryByText(/FAILED/)).not.toBeInTheDocument();
  });

  it('503 CHAIN_HEAD_MISSING → FAILED, chain head is missing', async () => {
    handler = () => json(503, { error: 'CHAIN_HEAD_MISSING' });
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText(/Chain head check FAILED: chain head is missing/);
    expect(screen.queryByText('Chain status unavailable')).not.toBeInTheDocument();
  });

  it('503 with another code → unavailable, not FAILED', async () => {
    handler = () => json(503, { error: 'DB_UNAVAILABLE' });
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText('Chain status unavailable');
    expect(screen.queryByText(/FAILED/)).not.toBeInTheDocument();
  });

  it('ok with head_matches_events_table=false → FAILED at that seq', async () => {
    handler = () => json(200, { ...CHAIN_OK, head_matches_events_table: false });
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText(/Chain head check FAILED at seq #42/);
  });

  it('ok with head_matches_events_table=true → head check passed, says it is a head check only', async () => {
    handler = () => json(200, CHAIN_OK);
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText(/Head check passed at seq #42/);
    const status = document.querySelector('[data-chain-state="passed"]')!;
    expect(status).toHaveTextContent(/head check only/);
    expect(status).toHaveTextContent(/verify-chain/);
    expect(status).not.toHaveTextContent(/verified/i);
    expect(screen.queryByText(/FAILED/)).not.toBeInTheDocument();
    // Green tint and border when OK.
    const banner = document.querySelector('[data-chain-status="ok"]')!;
    expect(banner.className).toMatch(/\bbg-success\/10\b/);
    expect(banner.className).toMatch(/\bborder-success\/40\b/);
  });
});

describe('M13: below md a passed check folds its details behind "Details"', () => {
  const hiddenBelowMd = (el: Element | null) => !!el && /(^|\s)max-md:hidden(\s|$)/.test(el.className);

  it('passed: result, checked time, Check again and the short line stay; explanation, seq and hash fold; Details opens them', async () => {
    handler = () => json(200, CHAIN_OK);
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText(/Head check passed at seq #42/);
    const banner = document.querySelector('[data-chain-state="passed"]') as HTMLElement;
    const details = within(banner).getByRole('button', { name: 'Details' });
    expect(details).toHaveAttribute('aria-expanded', 'false');
    expect(details.className).toMatch(/\bmd:hidden\b/);
    const short = banner.querySelector('[data-chain-short]')!;
    expect(short).toHaveTextContent('Head check only, not the whole chain.');
    expect(short.className).toMatch(/\bmd:hidden\b/);
    const explain = banner.querySelector('[data-chain-explain]')!;
    expect(hiddenBelowMd(explain)).toBe(true);
    const fact = (label: string) => within(banner).getByText(label).parentElement!;
    expect(hiddenBelowMd(fact('Head seq'))).toBe(true);
    expect(hiddenBelowMd(fact('Head hash'))).toBe(true);
    expect(hiddenBelowMd(fact('Checked at'))).toBe(false);
    expect(hiddenBelowMd(within(banner).getByRole('button', { name: 'Check again' }))).toBe(false);
    for (const id of details.getAttribute('aria-controls')!.split(' ')) expect(document.getElementById(id)).not.toBeNull();

    fireEvent.click(details);
    expect(details).toHaveAttribute('aria-expanded', 'true');
    expect(hiddenBelowMd(banner.querySelector('[data-chain-explain]'))).toBe(false);
    expect(hiddenBelowMd(fact('Head seq'))).toBe(false);
    expect(hiddenBelowMd(fact('Head hash'))).toBe(false);
    expect(banner.querySelector('[data-chain-short]')).toBeNull();
  });

  it('M7: the first check, still running, shows the same facts as placeholders and keeps Details’ place', async () => {
    handler = () => new Promise<Response>(() => {});
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText('Checking the chain head…');
    const banner = document.querySelector('[data-chain-state="checking"]') as HTMLElement;
    const dl = banner.querySelector('dl')!;
    expect(dl).toHaveAttribute('aria-hidden', 'true');
    expect([...dl.querySelectorAll('dt')].map(d => d.textContent)).toEqual(['Head seq', 'Checked at', 'Head hash']);
    expect(banner.querySelector('[data-chain-details-space]')!.className).toMatch(/\bmd:hidden\b/);
  });

  it.each([
    ['failed', () => json(200, { ...CHAIN_OK, head_matches_events_table: false }), /Chain head check FAILED at seq #42/],
    ['failed (head missing)', () => json(503, { error: 'CHAIN_HEAD_MISSING' }), /chain head is missing/],
    ['unavailable', () => json(502, { error: 'GATEWAY_UNREACHABLE' }), /Chain status unavailable/],
  ])('%s: never folded, no Details', async (_name, answer, title) => {
    handler = answer;
    render(<ChainStatusBanner />, { wrapper: Wrapper });
    await screen.findByText(title);
    const banner = document.querySelector('[data-chain-state]') as HTMLElement;
    expect(within(banner).queryByRole('button', { name: 'Details' })).toBeNull();
    expect(banner.querySelector('.max-md\\:hidden')).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Item 4 — Audit table
// ---------------------------------------------------------------------------

function auditEv(seq: number, tool: string) {
  return {
    seq_no: seq, action_run_id: 'r', event_type: 'proposed', actor_id: 'agent-001',
    tool_name: tool, payload_redacted: null, metadata: null, created_at: '2026-01-01T00:00:00.000Z',
  };
}

describe('AuditTable', () => {
  it('newest first: after "Load more" then a refresh, new rows appear on top with no duplicates or gaps', async () => {
    // Fake only the timers SWR's refresh uses; promises and fetch stay real.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    try {
      // A tiny gateway: order=desc, two events per page, cursor = last seq_no seen.
      const log = [1, 2, 3, 4, 5];
      handler = (url) => {
        expect(url.searchParams.get('order')).toBe('desc');
        const cursor = url.searchParams.get('cursor');
        const below = cursor === null ? Infinity : Number(cursor);
        const rows = log.filter(n => n < below).sort((x, y) => y - x);
        const page = rows.slice(0, 2);
        return json(200, {
          events: page.map(n => auditEv(n, `tool-${n}`)),
          next_cursor: rows.length > 2 ? String(page[page.length - 1]) : null,
        });
      };
      const shownSeqs = () => screen.getAllByRole('row').slice(1).map(r => Number(r.querySelector('td')!.textContent));

      render(<AuditTable filters={{}} />, { wrapper: Wrapper });
      await screen.findByText('tool-5');
      expect(shownSeqs()).toEqual([5, 4]);
      fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
      await screen.findByText('tool-3');
      expect(shownSeqs()).toEqual([5, 4, 3, 2]);

      // Two new events arrive; the 30 s page 1 refresh brings them. The pages
      // already loaded stay as they were.
      log.push(6, 7);
      await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
      // Load more moved focus to the first new row, so the new events wait above the log.
      expect(await screen.findByRole('button', { name: 'Show 2 new events' })).toBeInTheDocument();
      expect(shownSeqs()).toEqual([5, 4, 3, 2]);
      await leaveTable();
      await screen.findByText('tool-7');
      await waitFor(() => expect(shownSeqs()).toEqual([7, 6, 5, 4, 3, 2]));

      // The full refresh re-reads the two loaded pages from the top ([7,6] [5,4]);
      // Load more then continues exactly where the list ends.
      await pollTick();
      await waitFor(() => expect(shownSeqs()).toEqual([7, 6, 5, 4]));
      fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
      await waitFor(() => expect(shownSeqs()).toEqual([7, 6, 5, 4, 3, 2]));
      fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
      await waitFor(() => expect(shownSeqs()).toEqual([7, 6, 5, 4, 3, 2, 1]));
      expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('failed load → error with Retry, never "No audit events"; Retry recovers', async () => {
    let fail = true;
    handler = () => fail
      ? json(502, { error: 'GATEWAY_UNREACHABLE' })
      : json(200, { events: [auditEv(1, 'tool_ok')], next_cursor: null });

    const { container } = render(<AuditTable filters={{}} />, { wrapper: Wrapper });
    const seen = watchText(container);

    await screen.findByText("Couldn’t load the audit log.");
    fail = false;
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByText('tool_ok');
    expect(seen.some(t => /No audit events|No events match/.test(t))).toBe(false);
  });

  it('a filter change starts at page 1 (no cursor carried over)', async () => {
    handler = (url) => {
      const tool = url.searchParams.get('tool_name');
      const cursor = url.searchParams.get('cursor');
      if (tool === 'a' && !cursor) return json(200, { events: [auditEv(1, 'a-first')], next_cursor: 'a-c1' });
      if (tool === 'a' && cursor === 'a-c1') return json(200, { events: [auditEv(2, 'a-second')], next_cursor: null });
      if (tool === 'b') return json(200, { events: [auditEv(3, 'b-first')], next_cursor: null });
      throw new Error(`unexpected ${url.toString()}`);
    };

    const { rerender } = render(<AuditTable filters={{ tool_name: 'a' }} />, { wrapper: Wrapper });
    await screen.findByText('a-first');
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    await screen.findByText('a-second');

    rerender(<AuditTable filters={{ tool_name: 'b' }} />);
    await screen.findByText('b-first');
    const bCalls = calls().filter(u => u.searchParams.get('tool_name') === 'b');
    expect(bCalls.length).toBeGreaterThan(0);
    expect(bCalls.every(u => !u.searchParams.has('cursor'))).toBe(true);
    expect(screen.queryByText('a-first')).not.toBeInTheDocument();
  });

  it('filter A, then B, then straight back to A → A rows show, never "No audit events"', async () => {
    let releaseB: () => void = () => {};
    handler = (url) => {
      const tool = url.searchParams.get('tool_name');
      if (tool === 'a') return json(200, { events: [auditEv(1, 'a-row')], next_cursor: null });
      if (tool === 'b') {
        // B is slow: it answers only after we have switched back to A.
        return new Promise<Response>(resolve => {
          releaseB = () => resolve(json(200, { events: [auditEv(2, 'b-row')], next_cursor: null }));
        });
      }
      throw new Error(`unexpected ${url.toString()}`);
    };

    const { container, rerender } = render(<AuditTable filters={{ tool_name: 'a' }} />, { wrapper: Wrapper });
    const seen = watchText(container);
    await screen.findByText('a-row');

    rerender(<AuditTable filters={{ tool_name: 'b' }} />);
    rerender(<AuditTable filters={{ tool_name: 'a' }} />);
    await screen.findByText('a-row');

    // Let B's late answer land; A must still be what's shown.
    await act(async () => { releaseB(); await Promise.resolve(); });
    await waitFor(() => expect(screen.getByText('a-row')).toBeInTheDocument());
    expect(screen.queryByText('b-row')).not.toBeInTheDocument();
    expect(seen.some(t => /No audit events|No events match/.test(t))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Audit filters
// ---------------------------------------------------------------------------

describe('AuditFilters', () => {
  it('debounces text filters: typing sends one request for the final value', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    try {
      handler = (url) => json(200, {
        events: [auditEv(1, url.searchParams.get('tool_name') ?? 'unfiltered')],
        next_cursor: null,
      });
      render(<AuditFilters />, { wrapper: Wrapper });
      await screen.findByText('unfiltered');

      const input = screen.getByPlaceholderText('Tool name');
      for (const v of ['c', 'cr', 'cre', 'crea', 'create']) {
        fireEvent.change(input, { target: { value: v } });
        await act(async () => { await vi.advanceTimersByTimeAsync(50); });
      }
      const toolCalls = () => calls().filter(u => u.searchParams.has('tool_name'));
      expect(toolCalls()).toHaveLength(0);

      await act(async () => { await vi.advanceTimersByTimeAsync(TEXT_FILTER_DEBOUNCE_MS); });
      await screen.findByText('create');
      expect(toolCalls().map(u => u.searchParams.get('tool_name'))).toEqual(['create']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('lists evidence_exported, receipt_write_failed and quorum_vote', () => {
    handler = () => json(200, { events: [], next_cursor: null });
    render(<AuditFilters />, { wrapper: Wrapper });
    const options = screen.getAllByRole('option').map(o => (o as HTMLOptionElement).value);
    for (const t of ['evidence_exported', 'receipt_write_failed', 'quorum_vote']) {
      expect(options).toContain(t);
    }
  });
});
