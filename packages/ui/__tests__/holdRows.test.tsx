import { render, screen, waitFor, renderHook, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig } from 'swr';
import { useRef, type ReactNode } from 'react';
import { HistoryTable } from '@/components/history/HistoryTable';
import { AUDIT_FULL_REFRESH_MS } from '@/components/audit/AuditTable';
import { StableHistory, historyUrl, HISTORY_FULL_REFRESH_MS, type HistoryRun, type HistoryResponse } from '@/lib/historyRuns';
import { useHeldNew, usePointerFocusHold } from '@/lib/useHold';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { leaveTable } from './helpers/poll';

// R3/R7: History and Audit keep rows still while the pointer or focus is on
// them; new rows wait behind "Show N new".

describe('refresh periods', () => {
  it('History and Audit re-read every loaded page every 60 s', () => {
    expect(HISTORY_FULL_REFRESH_MS).toBe(60_000);
    expect(AUDIT_FULL_REFRESH_MS).toBe(60_000);
  });
});

describe('usePointerFocusHold', () => {
  function Box({ onHold }: { onHold: (h: boolean) => void }) {
    const ref = useRef<HTMLDivElement>(null);
    onHold(usePointerFocusHold(ref));
    return <div ref={ref} data-testid="box"><button>inside</button></div>;
  }

  it('holds while the pointer is over it or focus is inside; releases when both leave', async () => {
    let held = false;
    render(<><Box onHold={h => { held = h; }} /><button>outside</button></>);
    const box = screen.getByTestId('box');
    expect(held).toBe(false);
    act(() => { box.dispatchEvent(new PointerEvent('pointerenter')); });
    expect(held).toBe(true);
    act(() => { screen.getByRole('button', { name: 'inside' }).focus(); });
    act(() => { box.dispatchEvent(new PointerEvent('pointerleave')); });
    expect(held).toBe(true); // focus is still inside
    act(() => { screen.getByRole('button', { name: 'outside' }).focus(); });
    expect(held).toBe(false);
  });

  it('a focused element that is removed releases the hold (no focusout fires)', () => {
    let held = false;
    const { rerender } = render(<Box onHold={h => { held = h; }} />);
    act(() => { screen.getByRole('button', { name: 'inside' }).focus(); });
    expect(held).toBe(true);
    act(() => { screen.getByRole('button', { name: 'inside' }).remove(); });
    rerender(<Box onHold={h => { held = h; }} />);
    expect(held).toBe(false);
  });
});

describe('useHeldNew', () => {
  const ids = (xs: number[]) => xs;
  it('new items on top wait while holding; items below (Load more) always show; reveal and release show all', () => {
    const { result, rerender } = renderHook(
      ({ items, holding, reset }: { items: number[]; holding: boolean; reset: string }) => useHeldNew(items, x => x, holding, reset),
      { initialProps: { items: ids([5, 4, 3]), holding: true, reset: 'a' } },
    );
    expect(result.current.visible).toEqual([5, 4, 3]);
    rerender({ items: [7, 6, 5, 4, 3, 2, 1], holding: true, reset: 'a' });
    expect(result.current.visible).toEqual([5, 4, 3, 2, 1]);
    expect(result.current.held).toBe(2);
    act(() => result.current.reveal());
    rerender({ items: [7, 6, 5, 4, 3, 2, 1], holding: true, reset: 'a' });
    expect(result.current.visible).toEqual([7, 6, 5, 4, 3, 2, 1]);
    rerender({ items: [8, 7, 6, 5, 4, 3, 2, 1], holding: true, reset: 'a' });
    expect(result.current.held).toBe(1);
    rerender({ items: [8, 7, 6, 5, 4, 3, 2, 1], holding: false, reset: 'a' });
    expect(result.current.visible).toHaveLength(8);
    expect(result.current.held).toBe(0);
  });

  it('a new filter starts over: nothing is held', () => {
    const { result, rerender } = renderHook(
      ({ items, reset }: { items: number[]; reset: string }) => useHeldNew(items, x => x, true, reset),
      { initialProps: { items: [3, 2], reset: 'all' } },
    );
    rerender({ items: [9, 8], reset: 'executed' });
    expect(result.current.visible).toEqual([9, 8]);
    expect(result.current.held).toBe(0);
  });
});

describe('StableHistory: new decisions that arrive in two parts', () => {
  const T0 = Date.UTC(2026, 0, 1);
  const h = (n: number): HistoryRun => ({
    id: `id-${String(n).padStart(3, '0')}`, correlation_id: `c-${n}`, tool_name: 't', actor_id: 'a', current_state: 'executed',
    risk_tier: 1, ttl_expires_at: null, created_at: new Date(T0).toISOString(), updated_at: new Date(T0 + n * 1000).toISOString(),
    approved_by: null, target: null, decided_by: null, decided_at: null,
  });
  const pageOf = (ns: number[], next: string | null = null): HistoryResponse => ({ runs: ns.map(h), next_cursor: next });
  const order = (rs: HistoryRun[]) => rs.map(r => Number(r.correlation_id.slice(2)));

  it('page 1 first, the rest at the full refresh: all of them above the older rows, newest first', () => {
    const list = new StableHistory(false);
    expect(order(list.merge([pageOf([10, 9, 8], 'x'), pageOf([7, 6])]))).toEqual([10, 9, 8, 7, 6]);
    // Six new decisions; page 1 (three rows) brings the newest three.
    expect(order(list.merge([pageOf([16, 15, 14], 'x'), pageOf([10, 9, 8], 'x'), pageOf([7, 6])]))).toEqual([16, 15, 14, 10, 9, 8, 7, 6]);
    // The full refresh brings the other three: they go with the new ones, not at the bottom.
    expect(order(list.merge([pageOf([16, 15, 14], 'x'), pageOf([13, 12, 11], 'x')]))).toEqual([16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6]);
    // Load more (older) still goes at the bottom.
    expect(order(list.merge([pageOf([16, 15, 14], 'x'), pageOf([13, 12, 11], 'x'), pageOf([5, 4])]))).toEqual([16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4]);
  });
});

// ---------------------------------------------------------------------------
// History "Show N new"
// ---------------------------------------------------------------------------

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
let pollHead: () => Promise<unknown> = async () => {};
function Refresher() {
  const { mutate } = useSWRConfig();
  pollHead = () => mutate(historyUrl('all'));
  return null;
}
function Page({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <Refresher />
      <h1 id={PAGE_HEADING_ID} tabIndex={-1}>History</h1>
      {children}
    </SWRConfig>
  );
}

const T0 = Date.UTC(2026, 0, 1);
function hrun(n: number) {
  return {
    id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`, correlation_id: `c-${n}`, tool_name: 'create_issue',
    actor_id: `agent-${n}`, current_state: 'executed', risk_tier: 1, ttl_expires_at: null,
    created_at: new Date(T0).toISOString(), updated_at: new Date(T0 + n * 60_000).toISOString(), approved_by: null,
  };
}
let decided: ReturnType<typeof hrun>[];
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/runs') return json(200, { runs: [...decided].sort((a, b) => b.updated_at.localeCompare(a.updated_at)), next_cursor: null });
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  throw new Error(`unexpected ${url.toString()}`);
});
beforeEach(() => { decided = [1, 2, 3].map(hrun); fetchMock.mockClear(); vi.stubGlobal('fetch', fetchMock); });
afterEach(() => { vi.unstubAllGlobals(); });

const shown = () => [...document.querySelectorAll('[data-row-open]')].map(b => b.getAttribute('data-row-open'));

describe('History: new decisions while the pointer is on the list', () => {
  it('wait behind an announced "Show N new decisions"; pressing it shows them and moves focus to the first row', async () => {
    const user = userEvent.setup();
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shown()).toHaveLength(3));
    const before = shown();
    await user.hover(document.querySelector('[data-row-open]')!);

    decided = [...decided, hrun(4), hrun(5)];
    await act(async () => { await pollHead(); });
    const button = await screen.findByRole('button', { name: 'Show 2 new decisions' });
    expect(button.closest('[role="status"]')).not.toBeNull();
    expect(shown()).toEqual(before);

    await user.click(button);
    await waitFor(() => expect(shown()).toHaveLength(5));
    expect(shown()[0]).toBe(hrun(5).id);
    expect(document.activeElement).toBe(document.querySelector('[data-row-open]'));
    expect(screen.queryByRole('button', { name: /Show \d+ new/ })).toBeNull();
  });

  it('appear on their own once the pointer leaves', async () => {
    const user = userEvent.setup();
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shown()).toHaveLength(3));
    await user.hover(document.querySelector('[data-row-open]')!);
    decided = [...decided, hrun(4)];
    await act(async () => { await pollHead(); });
    await screen.findByRole('button', { name: 'Show 1 new decision' });
    await leaveTable();
    await waitFor(() => expect(shown()).toEqual([4, 3, 2, 1].map(n => hrun(n).id)));
  });

  it('with the pointer and focus elsewhere, new decisions go straight on top', async () => {
    render(<Page><HistoryTable /></Page>);
    await waitFor(() => expect(shown()).toHaveLength(3));
    decided = [...decided, hrun(4)];
    await act(async () => { await pollHead(); });
    await waitFor(() => expect(shown()).toEqual([4, 3, 2, 1].map(n => hrun(n).id)));
    expect(document.querySelector('[data-new-rows]')).toHaveAttribute('data-new-rows', '0');
  });
});
