import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { RunsTable } from '@/components/queue/RunsTable';
import SystemPage from '@/app/system/page';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { queueFullRefresh } from './helpers/poll';
import { BLOCKED_TOOL_LABEL, BLOCKED_TOOL_NOTE, blockedBannerText, blockedToolNames, isBlockedTool } from '@/lib/blockedTools';

// The blocked-tools flag: the gateway's approver catalog sends blocked_no_allowlist per tool
// (true when its resource allowlist is missing or empty, so every call is blocked). The
// Queue banner and the System page's Tools table are built from that flag alone.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}

type Tool = { name: string; action_class: string; risk_tier: number; schema: object; blocked_no_allowlist?: boolean };
const tool = (name: string, action_class: string, blocked?: boolean): Tool => ({
  name, action_class, risk_tier: action_class === 'read' ? 1 : action_class === 'write' ? 2 : 3, schema: {},
  ...(blocked === undefined ? {} : { blocked_no_allowlist: blocked }),
});

const NONE    = [tool('list_issues', 'read', false), tool('create_pull_request', 'write', false)];
const ONE     = [tool('list_issues', 'read', true), tool('create_pull_request', 'write', false)];
const SEVERAL = [tool('list_issues', 'read', true), tool('create_pull_request', 'write', true), tool('close_issue', 'destructive', false)];
// An older gateway: no flag at all.
const OLDER   = [tool('list_issues', 'read'), tool('create_pull_request', 'write')];

let tools: Tool[];
const RUN = {
  id: '00000000-0000-4000-8000-000000000001', correlation_id: 'c-1', tool_name: 'create_pull_request', actor_id: 'agent-01',
  current_state: 'pending_approval', risk_tier: 2, ttl_expires_at: new Date(Date.now() + 300_000).toISOString(),
  created_at: new Date(Date.now() - 60_000).toISOString(), target: 'acme/widgets',
};

// Gateway down: these answer 502 like the UI's proxy does when it can't reach the gateway.
let catalogDown = false;
let runsDown = false;
const UNREACHABLE = () => json(502, { error: 'GATEWAY_UNREACHABLE' });

const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const path = new URL(String(input), 'http://localhost').pathname;
  if (path === '/api/catalog') return catalogDown ? UNREACHABLE() : json(200, { catalog_version: 'v1', tools });
  if (path === '/api/runs') return runsDown ? UNREACHABLE() : json(200, { runs: [RUN], next_cursor: null });
  if (path === '/api/audit') return json(200, { events: [], next_cursor: null });
  if (path === '/api/system/status') return json(200, { health: { status: 200, body: { ok: true } }, ready: { status: 200, body: { ok: true } } });
  if (path === '/api/circuit-breakers') return json(200, { circuit_breakers: [] });
  if (path === '/api/receipt-keys') return json(200, { keys: [] });
  throw new Error(`unexpected ${path}`);
});

beforeEach(() => { catalogDown = false; runsDown = false; fetchMock.mockClear(); vi.stubGlobal('fetch', fetchMock); });
afterEach(() => { vi.unstubAllGlobals(); });

function renderQueue() {
  return render(
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Pending approvals</h1>
        <RunsTable />
      </ToastProvider>
    </SWRConfig>,
  );
}
const renderSystem = () => render(<SWRConfig value={SWR_TEST_CONFIG}><SystemPage /></SWRConfig>);
const banner = () => document.querySelector('[data-blocked-tools]');
const queueLoaded = () => screen.findByRole('button', { name: 'Open create_pull_request requested by agent-01' });
const catalogFetched = () => waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/api/catalog'))).toBe(true));
const toolsCard = () => document.querySelector('[data-system-card="tools"]') as HTMLElement;
const blockedRows = () => [...toolsCard().querySelectorAll('[data-tool-row]')]
  .filter(r => r.querySelector('[data-tool-blocked]'))
  .map(r => r.getAttribute('data-tool-row'));

describe('lib/blockedTools', () => {
  it('only an exact true counts; a missing or non-boolean flag never does', () => {
    expect(isBlockedTool({ name: 'a', blocked_no_allowlist: true })).toBe(true);
    for (const v of [false, undefined, null, 'true', 1, {}]) expect(isBlockedTool({ name: 'a', blocked_no_allowlist: v })).toBe(false);
    expect(isBlockedTool({ name: 'a' })).toBe(false);
    expect(blockedToolNames(SEVERAL)).toEqual(['list_issues', 'create_pull_request']);
    expect(blockedToolNames(OLDER)).toEqual([]);
  });

  it('the wording covers reads, names no file and fits one tool or several', () => {
    const one = blockedBannerText(1);
    const many = blockedBannerText(2);
    expect(one.lead).toContain('this tool is blocked');
    expect(one.tail).toContain('for it in');
    expect(many.lead).toMatch(/^Every call to these tools is blocked/);
    expect(many.tail).toContain('for them in');
    for (const t of [one, many, { lead: BLOCKED_TOOL_NOTE, tail: '' }]) {
      const text = `${t.lead} ${t.tail}`;
      expect(text).toContain('reads included');
      expect(text).not.toMatch(/tools\.json|config\/|write\/destructive/);
    }
    expect(`${one.tail} ${many.tail}`).toContain('the tool catalog');
  });
});

describe('Queue banner', () => {
  it('none blocked: no banner', async () => {
    tools = NONE;
    renderQueue();
    await queueLoaded();
    await catalogFetched();
    expect(banner()).toBeNull();
  });

  it('one blocked tool: singular wording with its name', async () => {
    tools = ONE;
    renderQueue();
    await waitFor(() => expect(banner()).not.toBeNull());
    expect(banner()!.textContent).toBe(`${blockedBannerText(1).lead} list_issues. ${blockedBannerText(1).tail}`);
    expect(banner()).not.toHaveTextContent('create_pull_request');
  });

  it('several blocked tools: plural wording listing each, reads included', async () => {
    tools = SEVERAL;
    renderQueue();
    await waitFor(() => expect(banner()).not.toBeNull());
    expect(banner()!.textContent).toBe(`${blockedBannerText(2).lead} list_issues, create_pull_request. ${blockedBannerText(2).tail}`);
    expect(banner()).not.toHaveTextContent('close_issue');
    expect(banner()!.textContent).toContain('reads included');
  });

  it('an older gateway that sends no flag: no banner, and the queue still works', async () => {
    tools = OLDER;
    renderQueue();
    await queueLoaded();
    await catalogFetched();
    expect(banner()).toBeNull();
  });
});

describe('System page Tools table', () => {
  async function loaded() {
    renderSystem();
    await waitFor(() => expect(toolsCard().querySelectorAll('[data-tool-row]').length).toBeGreaterThan(0));
  }

  it('none blocked: no row is marked', async () => {
    tools = NONE;
    await loaded();
    expect(blockedRows()).toEqual([]);
    expect(toolsCard()).not.toHaveTextContent(BLOCKED_TOOL_LABEL);
  });

  it('one blocked tool: only that row is marked, in words (not colour alone)', async () => {
    tools = ONE;
    await loaded();
    expect(blockedRows()).toEqual(['list_issues']);
    const mark = toolsCard().querySelector('[data-tool-row="list_issues"] [data-tool-blocked]')!;
    expect(mark).toHaveTextContent(BLOCKED_TOOL_LABEL);
    expect(mark).toHaveTextContent(BLOCKED_TOOL_NOTE);
  });

  it('several blocked tools: each is marked, the others are not', async () => {
    tools = SEVERAL;
    await loaded();
    expect(blockedRows()).toEqual(['list_issues', 'create_pull_request']);
  });

  it('blocked tools are not counted as tripped circuit breakers in the header', async () => {
    tools = SEVERAL;
    await loaded();
    await waitFor(() => expect(toolsCard().querySelector('[data-breakers-tripped]')).toHaveTextContent('0 circuit breakers tripped'));
    expect(toolsCard()).not.toHaveTextContent(/blocking/);
  });

  it('an older gateway that sends no flag: no row is marked', async () => {
    tools = OLDER;
    await loaded();
    expect(blockedRows()).toEqual([]);
  });
});

describe('Queue banner while the catalog request fails', () => {
  // One SWR cache across renders, as in the app: leaving the Queue and coming back
  // shows cached data while it revalidates, so a failed refresh leaves old data behind.
  function sharedQueue() {
    const cache = new Map();
    const config = { ...SWR_TEST_CONFIG, provider: () => cache };
    return () => render(
      <SWRConfig value={config}>
        <ToastProvider>
          <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Pending approvals</h1>
          <RunsTable />
        </ToastProvider>
      </SWRConfig>,
    );
  }

  it('catalog fails, queue loads: banner hidden next to the catalog error; shown again after a successful Retry', async () => {
    tools = SEVERAL;
    const renderShared = sharedQueue();
    const first = renderShared();
    await waitFor(() => expect(banner()).not.toBeNull());
    first.unmount();

    catalogDown = true;
    renderShared();
    await screen.findByText('Couldn’t load the tool catalog.');
    expect(banner()).toBeNull();
    expect(await queueLoaded()).toBeInTheDocument();

    catalogDown = false;
    await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(banner()).not.toBeNull());
    expect(banner()!.textContent).toBe(`${blockedBannerText(2).lead} list_issues, create_pull_request. ${blockedBannerText(2).tail}`);
    expect(screen.queryByText('Couldn’t load the tool catalog.')).toBeNull();
  });

  it('gateway down (queue and catalog both fail): banner hidden next to "didn’t load either"; back after Retry', async () => {
    tools = ONE;
    const renderShared = sharedQueue();
    const first = renderShared();
    await waitFor(() => expect(banner()).not.toBeNull());
    await queueLoaded();
    first.unmount();

    catalogDown = true; runsDown = true;
    renderShared();
    await screen.findByText('Couldn’t load the tool catalog.');
    await queueFullRefresh(); // the queue's next poll fails too
    await screen.findByText(/The tool catalog didn’t load either\./);
    expect(banner()).toBeNull();

    catalogDown = false; runsDown = false;
    expect(screen.queryByText('Couldn’t load the tool catalog.')).toBeNull(); // one box per outage
    expect(screen.getAllByRole('button', { name: 'Retry' })).toHaveLength(1);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(banner()).not.toBeNull());
    expect(screen.queryByText(/didn’t load either/)).toBeNull();
  });
});
