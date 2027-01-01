/**
 * Stage 2: the gateway proves every run from its HMAC-verified audit log.
 * The UI must never present a run the gateway can't prove as genuine:
 *  - /runs marks it verified: false → "Can't be verified" on the queue and history rows;
 *  - detail / approve / reject answer 409 AUDIT_PROOF_FAILED → a plain explanation, nothing to decide;
 *  - a receipt whose signature doesn't verify answers 409 RECEIPT_INVALID;
 *  - the executor's AUDIT_PROOF_FAILED / EXECUTION_WINDOW_EXPIRED failures have plain sentences.
 */
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn() }) }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { RunsTable } from '@/components/queue/RunsTable';
import { RunRow } from '@/components/queue/RunRow';
import { ReceiptSection } from '@/components/history/ReceiptSection';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import { AUDIT_PROOF_TEXT, RECEIPT_INVALID_TEXT, actionErrorText, isAuditProofFailed } from '@/lib/gatewayErrors';
import { reasonText } from '@/lib/escalation';
import { evidenceErrorText } from '@/lib/evidence';
import { FetchError } from '@/lib/fetchJson';

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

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

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() },
  });
}

const now = Date.now();
const iso = (ms: number) => new Date(now + ms).toISOString();

function run(n: number, over: Record<string, unknown> = {}) {
  return {
    id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`,
    correlation_id: `c-${n}`, tool_name: 'create_pull_request', actor_id: `agent-0${n}`,
    current_state: 'pending_approval', risk_tier: 2 as const, ttl_expires_at: iso(5 * 60_000),
    created_at: iso(-60_000 + n), target: 'acme/widgets', ...over,
  };
}

const CATALOG = {
  catalog_version: 'v1',
  tools: [{ name: 'create_pull_request', action_class: 'write', risk_tier: 2, schema: { type: 'object', properties: { title: { type: 'string' } } } }],
};

let queue: ReturnType<typeof run>[];
let detail: (corr: string) => Response;
let decide: (kind: string) => Response;
const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, CATALOG);
  if (url.pathname === '/api/runs') return json(200, { runs: queue, next_cursor: null });
  if (url.pathname === '/api/audit') return json(200, { events: [], next_cursor: null });
  const m = /^\/api\/approval\/([^/]{1,64})\/(detail|approve|reject)$/.exec(url.pathname);
  if (m) return m[2] === 'detail' ? detail(decodeURIComponent(m[1]!)) : decide(m[2]!);
  throw new Error(`unexpected ${url.toString()}`);
});

beforeEach(() => {
  queue = [run(1), run(2, { verified: false })];
  detail = corr => corr === 'c-2'
    ? json(409, { error: 'AUDIT_PROOF_FAILED' })
    : json(200, { payload: { title: 'x' }, binding_hash: 'a'.repeat(64), catalog_version: 'v1', tool_name: 'create_pull_request', action_class: 'write', actor_id: 'agent-01', ttl_expires_at: iso(5 * 60_000) });
  decide = () => json(200, { status: 'approved' });
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); });

describe('texts for the new reason codes', () => {
  it('a refused decision (409 AUDIT_PROOF_FAILED) says nothing was decided', () => {
    expect(actionErrorText('Approve', 'AUDIT_PROOF_FAILED', 409)).toBe(AUDIT_PROOF_TEXT);
    expect(actionErrorText('Reject', 'AUDIT_PROOF_FAILED', 409)).toBe(AUDIT_PROOF_TEXT);
    expect(AUDIT_PROOF_TEXT).toMatch(/nothing was decided/);
    expect(isAuditProofFailed(new FetchError(409, 'AUDIT_PROOF_FAILED'))).toBe(true);
    expect(isAuditProofFailed(new FetchError(409, 'PAYLOAD_HASH_MISMATCH'))).toBe(false);
  });

  it.each(['AUDIT_PROOF_FAILED', 'EXECUTION_WINDOW_EXPIRED'])('the executor\'s %s failure has a sentence', code => {
    expect(reasonText(code, 'failed')).toMatch(/didn’t run/);
  });

  it('evidence export refused for an unproven run', () => {
    expect(evidenceErrorText(new FetchError(409, 'AUDIT_PROOF_FAILED'))).toMatch(/can’t be verified against the audit log/);
  });

  it('evidence export refused for its size', () => {
    expect(evidenceErrorText(new FetchError(400, 'EXPORT_TOO_LARGE'))).toMatch(/Nothing was exported\. Narrow the time window or export single runs/);
  });
});

describe('a run the gateway can\'t prove', () => {
  it('is marked on its queue row, in text and in the open button\'s name', () => {
    render(<table><tbody>
      <RunRow run={run(2, { verified: false })} serverDate={null} fetchStart={0} clientReceiveTime={0} isSelected={false} onClick={() => undefined} />
      <RunRow run={run(1, { verified: true })} serverDate={null} fetchStart={0} clientReceiveTime={0} isSelected={false} onClick={() => undefined} />
    </tbody></table>);
    const bad = document.querySelector('[data-row-open="c-2"]')!.closest('tr')!;
    const good = document.querySelector('[data-row-open="c-1"]')!.closest('tr')!;
    expect(bad.querySelector('[data-unverified]')).toHaveTextContent('Can’t be verified');
    expect(good.querySelector('[data-unverified]')).toBeNull();
    expect(screen.getByRole('button', { name: 'Open create_pull_request requested by agent-02, can’t be verified' })).toBeInTheDocument();
  });

  it('its panel explains, shows no payload and offers no Approve', async () => {
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    await user.click(await screen.findByRole('button', { name: /^Open create_pull_request requested by agent-02/ }));
    const dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    const box = await waitFor(() => { const el = dialog.querySelector('[data-unverified-detail]'); expect(el).not.toBeNull(); return el!; });
    expect(box).toHaveTextContent(AUDIT_PROOF_TEXT);
    expect(within(dialog).queryByText(/Approving lets/)).toBeNull();
    const approve = within(dialog).queryByRole('button', { name: 'Approve' });
    if (approve) expect(approve).toBeDisabled();
  });

  it('an approve the gateway refuses with AUDIT_PROOF_FAILED stops the panel', async () => {
    decide = () => json(409, { error: 'AUDIT_PROOF_FAILED' });
    const user = userEvent.setup();
    render(<Page><RunsTable /></Page>);
    await user.click(await screen.findByRole('button', { name: 'Open create_pull_request requested by agent-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'create_pull_request' });
    await within(dialog).findByText(/Approving lets/);
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(AUDIT_PROOF_TEXT);
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled());
  });
});

describe('a stored receipt that doesn\'t verify (409 RECEIPT_INVALID)', () => {
  it('is reported as such, not as a missing receipt', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname.endsWith('/receipt')) return json(409, { error: 'RECEIPT_INVALID' });
      if (url.pathname === '/api/receipt-keys') return json(200, { keys: [] });
      throw new Error(`unexpected ${url.toString()}`);
    }));
    const user = userEvent.setup();
    render(<ReceiptSection
      run={{ correlation_id: 'c-9', current_state: 'executed', tool_name: 'create_pull_request', decided_by: 'approver-1', payload_hash: 'a'.repeat(64) } as never}
      receiptWriteFailed={false} auditEvents={null} sectionLabel="x" />);
    await user.click(screen.getByRole('button', { name: 'Verify receipt' }));
    await waitFor(() => expect(document.querySelector('[data-receipt-error]')).toHaveTextContent(RECEIPT_INVALID_TEXT));
    expect(document.querySelector('[data-receipt-none]')).toBeNull();
  });
});
