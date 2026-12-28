import { render, screen, waitFor, within, act } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig, type Key } from 'swr';
import SystemPage from '@/app/system/page';
import { SYSTEM_KEYS, SYSTEM_CHECK_CONCURRENCY, SYSTEM_RECHECK_COOLDOWN_MS, SYSTEM_REFRESH_MS, runLimited, summaryOf, type CardName, type Outcome } from '@/components/system/SystemRefresh';
import { resetSessionEndForTests } from '@/lib/sessionEnd';
import { SYSTEM_STATUS_REFRESH_MS } from '@/components/system/GatewayStatusCard';
import { BREAKERS_REFRESH_MS } from '@/components/system/ToolsTable';
import { pollTick } from './helpers/poll';

// R1: System health shows an outage on every card promptly, and one
// "Check again" refreshes the whole page, inside the gateway's rate limits.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

type Route = 'status' | 'catalog' | 'breakers' | 'keys';
const PATHS: Record<string, Route> = {
  '/api/system/status': 'status', '/api/catalog': 'catalog', '/api/circuit-breakers': 'breakers', '/api/receipt-keys': 'keys',
};
const OK: Record<Route, () => Response> = {
  status: () => json(200, { health: { status: 200, body: { ok: true } }, ready: { status: 200, body: { ok: true } } }),
  catalog: () => json(200, { catalog_version: 'v1', tools: [{ name: 'create_issue', action_class: 'write', risk_tier: 1, schema: {} }] }),
  breakers: () => json(200, { circuit_breakers: [] }),
  keys: () => json(200, { keys: [] }),
};
const UNREACHABLE = () => json(502, { error: 'GATEWAY_UNREACHABLE' });
const BUSY = () => json(429, { error: 'RATE_LIMITED' });
const SESSION_ENDED = () => json(401, { error: 'UNAUTHENTICATED' });

/** What each route answers now. */
let answer: Record<Route, () => Response>;
/** When set, requests wait until released (to watch concurrency). */
let gate: Array<() => void> | null;
let inFlight = 0;
let maxInFlight = 0;
const requests: Route[] = [];

const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  if ((init?.method ?? 'GET') !== 'GET') throw new Error('the System page must never write');
  const route = PATHS[new URL(String(input), 'http://localhost').pathname];
  if (!route) throw new Error(`unexpected ${String(input)}`);
  requests.push(route);
  inFlight += 1;
  maxInFlight = Math.max(maxInFlight, inFlight);
  try {
    if (gate) await new Promise<void>(r => gate!.push(r));
    return answer[route]();
  } finally {
    inFlight -= 1;
  }
});

let refreshCard: (route: Route) => Promise<unknown> = async () => {};
function Refresher() {
  const { mutate } = useSWRConfig();
  const keyOf: Record<Route, Key> = {
    status: SYSTEM_KEYS.status as unknown as Key, catalog: SYSTEM_KEYS.catalog,
    breakers: SYSTEM_KEYS.breakers as unknown as Key, keys: SYSTEM_KEYS.receiptKeys,
  };
  // The same request the card's 15 s poll makes.
  refreshCard = (route) => mutate(keyOf[route]);
  return null;
}

beforeEach(() => {
  answer = { ...OK };
  gate = null; inFlight = 0; maxInFlight = 0; requests.length = 0;
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); resetSessionEndForTests(); });

function renderPage() {
  return render(<SWRConfig value={SWR_TEST_CONFIG}><Refresher /><SystemPage /></SWRConfig>);
}
const card = (name: string) => document.querySelector(`[data-system-card="${name}"]`) as HTMLElement;
const CARD_NAMES = ['gateway', 'tools', 'receipt-keys'];
async function allLoaded() {
  await waitFor(() => expect(card('gateway').querySelector('[data-gateway-check="/ready"]')).toHaveTextContent('Ready'));
  await waitFor(() => expect(card('tools').querySelectorAll('[data-tool-row]')).toHaveLength(1));
  await waitFor(() => expect(card('receipt-keys').querySelector('[data-no-receipt-keys]')).not.toBeNull());
}
const count = (r: Route) => requests.filter(x => x === r).length;

describe('one cycle for the whole page', () => {
  it('every card polls every 15 s', () => {
    expect(SYSTEM_REFRESH_MS).toBe(15_000);
    expect(SYSTEM_STATUS_REFRESH_MS).toBe(SYSTEM_REFRESH_MS);
    expect(BREAKERS_REFRESH_MS).toBe(SYSTEM_REFRESH_MS);
  });

  it('runLimited never runs more than the limit at once and runs every task', async () => {
    let now = 0; let max = 0; const done: number[] = [];
    const tasks = Array.from({ length: 7 }, (_, i) => async () => {
      now += 1; max = Math.max(max, now);
      await new Promise(r => setTimeout(r, 1));
      now -= 1; done.push(i);
      if (i === 3) throw new Error('one card failing does not stop the rest');
    });
    await runLimited(tasks, 2);
    expect(max).toBe(2);
    expect(done.sort()).toEqual([0, 1, 2, 3, 4, 5, 6]);
  });
});

describe('"Check again" in the page header', () => {
  it('there is one, and none on the cards', async () => {
    renderPage();
    await allLoaded();
    expect(screen.getAllByRole('button', { name: 'Check again' })).toHaveLength(1);
    for (const name of CARD_NAMES) expect(within(card(name)).queryByRole('button', { name: 'Check again' })).toBeNull();
  });

  it(`refreshes every card, at most ${SYSTEM_CHECK_CONCURRENCY} requests at a time, then says when and what it found`, async () => {
    const user = userEvent.setup();
    renderPage();
    await allLoaded();
    requests.length = 0; maxInFlight = 0;
    gate = [];

    await user.click(screen.getByRole('button', { name: 'Check again' }));
    expect(screen.getByRole('button', { name: 'Checking…' })).toHaveAttribute('aria-busy', 'true');
    // Let the requests through one by one.
    while (requests.length < 4 || gate.length > 0) {
      await waitFor(() => expect(gate!.length).toBeGreaterThan(0));
      expect(inFlight).toBeLessThanOrEqual(SYSTEM_CHECK_CONCURRENCY);
      await act(async () => { gate!.shift()!(); });
    }
    expect(requests.sort()).toEqual(['breakers', 'catalog', 'keys', 'status']);
    expect(maxInFlight).toBeLessThanOrEqual(SYSTEM_CHECK_CONCURRENCY);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Check again' })).toBeInTheDocument());
    expect(document.querySelector('[data-system-checked-at]')).toHaveTextContent(/^Checked at /);
    expect(document.querySelector('[data-system-announce]')).toHaveTextContent(/^Checked at .+: everything is up to date\.$/);
  });

  it('pressing it again while it runs starts nothing new', async () => {
    const user = userEvent.setup();
    renderPage();
    await allLoaded();
    requests.length = 0;
    gate = [];
    const button = screen.getByRole('button', { name: 'Check again' });
    await user.click(button);
    await user.click(button);
    while (gate.length > 0 || requests.length < 4) {
      await waitFor(() => expect(gate!.length).toBeGreaterThan(0));
      await act(async () => { gate!.shift()!(); });
    }
    await waitFor(() => expect(screen.getByRole('button', { name: 'Check again' })).toBeInTheDocument());
    expect(requests).toHaveLength(4);
  });

  it('with the gateway down, the summary says so', async () => {
    const user = userEvent.setup();
    renderPage();
    await allLoaded();
    answer = { status: UNREACHABLE, catalog: UNREACHABLE, breakers: UNREACHABLE, keys: UNREACHABLE };
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(document.querySelector('[data-system-announce]')).toHaveTextContent(': the gateway is unreachable.'));
  });

  it('a busy gateway (429) is reported as busy, not down', async () => {
    const user = userEvent.setup();
    renderPage();
    await allLoaded();
    answer = { ...OK, catalog: BUSY };
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(document.querySelector('[data-system-announce]')).toHaveTextContent('the gateway was busy, so some cards will try again shortly.'));
    expect(card('tools').querySelector('[data-error-kind="busy"]')).not.toBeNull();
    expect(card('tools').querySelector('[data-error-kind="unreachable"]')).toBeNull();
  });
});

describe('M1: the Check again summary', () => {
  const map = (o: Partial<Record<CardName, Outcome>>) => new Map(Object.entries(o) as Array<[CardName, Outcome]>);
  const ALL_OK = { status: 'ok', breakers: 'ok', catalog: 'ok', receiptKeys: 'ok' } as const;

  it('says "up to date" only when every card answered with a success', () => {
    expect(summaryOf(map(ALL_OK), false)).toBe('everything is up to date');
    expect(summaryOf(map({}), false)).not.toBe('everything is up to date');
    expect(summaryOf(map({ status: 'ok', catalog: 'ok' }), false)).toBe('some cards didn’t answer');
  });

  it('a session end wins over every other result', () => {
    expect(summaryOf(map(ALL_OK), true)).toBe('your session has ended, so nothing was checked');
    expect(summaryOf(map({}), true)).toBe('your session has ended, so nothing was checked');
    for (const other of ['ok', 'unreachable', 'busy', 'error'] as const) {
      expect(summaryOf(map({ ...ALL_OK, status: other, catalog: 'session_ended' }), false)).toBe('your session has ended, so nothing was checked');
    }
  });

  it('after the session ends, pressing Check again never says "up to date"', async () => {
    const user = userEvent.setup();
    renderPage();
    await allLoaded();
    answer = { status: SESSION_ENDED, catalog: SESSION_ENDED, breakers: SESSION_ENDED, keys: SESSION_ENDED };
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(document.querySelector('[data-system-announce]')).toHaveTextContent(/^Checked at .+: your session has ended, so nothing was checked\.$/));
    expect(document.querySelector('[data-system-announce]')).not.toHaveTextContent('up to date');
  });

  it('one card finding the session ended beats another finding the gateway down', async () => {
    const user = userEvent.setup();
    renderPage();
    await allLoaded();
    answer = { status: UNREACHABLE, catalog: SESSION_ENDED, breakers: UNREACHABLE, keys: UNREACHABLE };
    await user.click(screen.getByRole('button', { name: 'Check again' }));
    await waitFor(() => expect(document.querySelector('[data-system-announce]')).toHaveTextContent(': your session has ended, so nothing was checked.'));
  });
});

describe('an outage found by one card shows on every card at once', () => {
  it('the other cards re-check straight away (not at their next poll) and each says when it last loaded', async () => {
    renderPage();
    await allLoaded();
    requests.length = 0;

    answer = { status: UNREACHABLE, catalog: UNREACHABLE, breakers: UNREACHABLE, keys: UNREACHABLE };
    await act(async () => { await refreshCard('status'); });

    for (const name of CARD_NAMES) {
      await waitFor(() => expect(card(name).querySelector('[data-error-kind="unreachable"]')).not.toBeNull());
    }
    // The tools card no longer reads as current ("No errors recorded" is gone with the table).
    expect(card('tools')).not.toHaveTextContent('No errors recorded');
    expect(card('tools')).not.toHaveTextContent(/\d+ circuit breakers? tripped/);
    expect(card('tools').querySelector('[data-breakers-tripped]')).toBeNull();
    expect(card('tools').querySelector('[data-catalog-version]')).toBeNull();
    expect(card('tools').querySelector('[data-last-ok]')).toHaveTextContent('Last successful check at');
    expect(card('receipt-keys').querySelector('[data-last-ok]')).toHaveTextContent('Last successful check at');
    expect(card('gateway')).toHaveTextContent('Last successful check at');
    expect(count('catalog')).toBe(1);
    expect(count('breakers')).toBe(1);
    expect(count('keys')).toBe(1);
  });

  it('when the gateway is back, the next poll shows it on every card (failed reads keep polling)', async () => {
    renderPage();
    await allLoaded();
    answer = { status: UNREACHABLE, catalog: UNREACHABLE, breakers: UNREACHABLE, keys: UNREACHABLE };
    await act(async () => { await refreshCard('status'); });
    for (const name of CARD_NAMES) {
      await waitFor(() => expect(card(name).querySelector('[data-error-kind="unreachable"]')).not.toBeNull());
    }
    answer = { ...OK };
    await pollTick();
    for (const name of CARD_NAMES) {
      await waitFor(() => expect(card(name).querySelector('[data-error-kind]')).toBeNull());
    }
    await allLoaded();
  });

  it('a re-check never sets off another: one round per change, none while it runs, then a cooldown', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    renderPage();
    await allLoaded();
    requests.length = 0;

    // Down: one re-check of the other three cards. Their own failures are no
    // new change, so nothing more follows.
    answer = { status: UNREACHABLE, catalog: UNREACHABLE, breakers: UNREACHABLE, keys: UNREACHABLE };
    await act(async () => { await refreshCard('status'); });
    await waitFor(() => expect(requests).toHaveLength(4));
    await act(async () => { await new Promise(r => setTimeout(r, 50)); });
    expect(requests).toHaveLength(4);

    // Back up within the cooldown: the card shows it, but no re-check (a flapping gateway can't loop).
    answer = { ...OK };
    await act(async () => { await refreshCard('catalog'); });
    await act(async () => { await new Promise(r => setTimeout(r, 50)); });
    expect(requests).toHaveLength(5);

    // Down again after the cooldown: one more round.
    vi.setSystemTime(Date.now() + SYSTEM_RECHECK_COOLDOWN_MS + 1);
    answer = { status: UNREACHABLE, catalog: UNREACHABLE, breakers: UNREACHABLE, keys: UNREACHABLE };
    await act(async () => { await refreshCard('status'); });
    await waitFor(() => expect(requests).toHaveLength(9));
    await act(async () => { await new Promise(r => setTimeout(r, 50)); });
    expect(requests).toHaveLength(9);
  });

  it('a 429 on one card is not an outage: the others are not re-checked', async () => {
    renderPage();
    await allLoaded();
    requests.length = 0;
    answer = { ...OK, status: BUSY };
    await act(async () => { await refreshCard('status'); });
    await waitFor(() => expect(card('gateway').querySelector('[data-error-kind="busy"]')).not.toBeNull());
    await act(async () => { await new Promise(r => setTimeout(r, 50)); });
    expect(requests).toEqual(['status']);
    expect(card('tools').querySelector('[data-error-kind]')).toBeNull();
  });
});
