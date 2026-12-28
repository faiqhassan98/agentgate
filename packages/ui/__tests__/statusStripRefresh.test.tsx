import { act, render, screen, waitFor } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig, useSWRConfig } from 'swr';
import { SystemStatusStrip } from '@/components/layout/SystemStatusStrip';
import { resetSessionEndForTests } from '@/lib/sessionEnd';

// The sidebar circuit-breaker strip when a refresh fails: keep the last known
// chips and say the status couldn't be refreshed, never quietly drop them.

const BREAKERS = [
  { tool_name: 'create_pull_request', error_count: 6, tripped: true, tripped_at: new Date().toISOString(), reset_at: new Date(Date.now() + 60_000).toISOString() },
  { tool_name: 'close_issue', error_count: 2, tripped: false, tripped_at: null, reset_at: null },
];

let answer: () => Response;
beforeEach(() => {
  answer = () => new Response(JSON.stringify({ circuit_breakers: BREAKERS }), { status: 200, headers: { 'content-type': 'application/json' } });
  vi.stubGlobal('fetch', vi.fn(async () => answer()));
});
afterEach(() => { vi.unstubAllGlobals(); resetSessionEndForTests(); });

let refresh: () => Promise<unknown> = async () => {};
function Refresher() {
  const { mutate } = useSWRConfig();
  refresh = () => mutate('/api/circuit-breakers');
  return null;
}

function renderStrip(variant: 'sidebar' | 'rail' | 'bar') {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false }}>
      <Refresher />
      <SystemStatusStrip variant={variant} />
    </SWRConfig>,
  );
}

const chips = () => [...document.querySelectorAll('[data-breaker-chip]')].map(c => c.getAttribute('data-breaker-chip'));
const failWith = (status: number, body: string) => {
  answer = () => new Response(body, { status, headers: { 'content-type': 'application/json' } });
};

describe.each(['sidebar', 'bar'] as const)('%s', (variant) => {
  it('keeps the last chips and says it couldn\'t refresh when a request fails', async () => {
    renderStrip(variant);
    await waitFor(() => expect(chips()).toEqual(['create_pull_request', 'close_issue']));
    expect(document.querySelector('[data-breaker-stale]')).toBeNull();

    failWith(500, JSON.stringify({ error: 'GATEWAY_UNREACHABLE' }));
    await act(async () => { await refresh().catch(() => {}); });

    expect(chips()).toEqual(['create_pull_request', 'close_issue']);
    expect(screen.getByText('Couldn’t refresh circuit-breaker status: the gateway isn’t answering.')).toHaveAttribute('data-breaker-stale');

    // The next good answer clears the note.
    answer = () => new Response(JSON.stringify({ circuit_breakers: BREAKERS.slice(1) }), { status: 200 });
    await act(async () => { await refresh(); });
    expect(chips()).toEqual(['close_issue']);
    expect(document.querySelector('[data-breaker-stale]')).toBeNull();
  });

  it('says it couldn\'t load when the first request fails', async () => {
    failWith(502, 'not json');
    renderStrip(variant);
    await waitFor(() => expect(screen.getByText('Couldn’t load circuit-breaker status.')).toHaveAttribute('data-breaker-stale'));
    expect(chips()).toEqual([]);
  });
});

it('rail: keeps the tripped count and names the failed refresh in its label', async () => {
  renderStrip('rail');
  const rail = await waitFor(() => {
    const r = document.querySelector<HTMLElement>('[data-breaker-rail]');
    expect(r).not.toBeNull();
    return r!;
  });
  const before = rail.querySelector('.sr-only')!.textContent!;
  const tone = rail.getAttribute('data-breaker-rail');
  failWith(500, '{}');
  await act(async () => { await refresh().catch(() => {}); });
  const after = document.querySelector<HTMLElement>('[data-breaker-rail]')!;
  expect(after.getAttribute('data-breaker-rail')).toBe(tone);
  expect(after.querySelector('.sr-only')!.textContent).toBe(`${before}. Couldn’t refresh circuit-breaker status.`);
  expect(after).toHaveAttribute('data-breaker-stale');
  expect(after.getAttribute('title')).toMatch(/couldn’t refresh/i);
  expect(after).toHaveTextContent(/couldn’t refresh/i);
});

describe('M9: the strip says why, so it reads as the same outage the page shows', () => {
  it.each([
    [502, { error: 'GATEWAY_UNREACHABLE' }, 'Couldn’t load circuit-breaker status: the gateway isn’t answering.'],
    [429, { error: 'RATE_LIMITED' }, 'Couldn’t load circuit-breaker status: the gateway is busy.'],
    [401, { error: 'UNAUTHENTICATED' }, 'Couldn’t load circuit-breaker status: your session has ended.'],
    [500, { error: 'SOMETHING_ELSE' }, 'Couldn’t load circuit-breaker status.'],
  ])('HTTP %i %j: "%s"', async (status, body, text) => {
    failWith(status, JSON.stringify(body));
    renderStrip('bar');
    await waitFor(() => expect(screen.getByText(text)).toHaveAttribute('data-breaker-stale'));
  });
});
