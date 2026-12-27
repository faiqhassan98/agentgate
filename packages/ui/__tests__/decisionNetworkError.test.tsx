import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn() }) }));

import { ActionDetailPanel } from '@/components/queue/ActionDetailPanel';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Approve/Reject when the request itself fails (network error) or its answer
// can't be read: the outcome is unknown, so say so and refresh the queue.

const UNCONFIRMED = "Couldn't confirm the request. Check the queue before trying again.";
const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}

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
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  if (url.pathname === '/api/approval/c-1/detail') {
    return json(200, {
      payload: { title: 'x' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
      tool_name: run.tool_name, action_class: 'write', actor_id: run.actor_id, ttl_expires_at: null,
    });
  }
  if (url.pathname === '/api/approval/c-1/approve' || url.pathname === '/api/approval/c-1/reject') return decide();
  throw new Error(`unexpected ${url.toString()}`);
});

const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
beforeEach(() => {
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
  unhandled.length = 0;
  process.on('unhandledRejection', onUnhandled);
});
afterEach(() => {
  process.off('unhandledRejection', onUnhandled);
  vi.unstubAllGlobals();
});

function renderPanel(onQueueChanged = vi.fn()) {
  render(
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Queue</h1>
        <ActionDetailPanel run={run} isOpen onClose={() => {}} onQueueChanged={onQueueChanged} />
      </ToastProvider>
    </SWRConfig>,
  );
  return onQueueChanged;
}

const notJson = () => Promise.resolve(new Response('<html>proxy error</html>', { status: 202, headers: { 'content-type': 'text/html' } }));
const networkDown = () => Promise.reject(new TypeError('Failed to fetch'));

describe.each([
  ['Approve', 'network error', networkDown],
  ['Approve', 'an answer that is not JSON', notJson],
  ['Reject', 'network error', networkDown],
])('%s with %s', (button, _what, failure) => {
  it('shows an alert, refreshes the queue and leaves the buttons usable', async () => {
    decide = failure;
    const onQueueChanged = renderPanel();
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: button })).toBeEnabled());

    await userEvent.click(within(dialog).getByRole('button', { name: button }));

    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent(UNCONFIRMED);
    expect(onQueueChanged).toHaveBeenCalledTimes(1);
    // Not a success, and nothing left spinning.
    expect(dialog.querySelector('[data-success]')).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled();
    expect(within(dialog).getByRole('button', { name: 'Reject' })).toBeEnabled();
    await new Promise(r => setTimeout(r, 0));
    expect(unhandled).toEqual([]);
  });
});
