import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import { generateKeyPairSync, createHash, webcrypto } from 'node:crypto';
import SystemPage from '@/app/system/page';
import { breakerVerdict, livenessVerdict, readinessVerdict, type CircuitBreaker } from '@/lib/system';
import { keyFingerprint, pemToDer } from '@/lib/keyFingerprint';

// Round 1: the read-only System health page.

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const NOW = Date.parse('2026-12-26T12:00:00Z');
const breaker = (over: Partial<CircuitBreaker> = {}): CircuitBreaker => ({
  tool_name: 'create_pull_request', error_count: 0, last_error_at: null, tripped: false, tripped_at: null, reset_at: null, ...over,
});

const pem = () => generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();

describe('verdicts', () => {
  it('/health: only ok:true with 200 is "Responding"', () => {
    expect(livenessVerdict({ status: 200, body: { ok: true } }).label).toBe('Responding');
    expect(livenessVerdict({ status: 200, body: { ok: false } }).label).toBe('Not responding');
    expect(livenessVerdict({ status: 502, body: null }).label).toBe('Not responding');
  });

  it('/ready: reason text per failure, never "Ready" without ok:true', () => {
    expect(readinessVerdict({ status: 200, body: { ok: true } }).label).toBe('Ready');
    const db = readinessVerdict({ status: 503, body: { ok: false, reason: 'db_unavailable' } });
    expect(db).toMatchObject({ label: 'Not ready', tone: 'danger' });
    expect(db.detail).toContain('database is unreachable');
    expect(readinessVerdict({ status: 503, body: { ok: false, reason: 'catalog_not_loaded' } }).detail).toContain('catalog isn’t loaded');
    expect(readinessVerdict({ status: 500, body: null }).detail).toBe('/ready answered HTTP 500.');
  });

  it('no breaker row is "No errors recorded", neutral, and says it isn’t a health check', () => {
    const v = breakerVerdict(undefined, NOW);
    expect(v).toMatchObject({ label: 'No errors recorded', tone: 'neutral' });
    expect(v.detail).toMatch(/isn’t a health check/);
    expect(`${v.label} ${v.detail}`).not.toMatch(/healthy|\bok\b|verified/i);
  });

  it('follows the gateway rule: tripped AND (no reset_at OR reset_at in the future) blocks', () => {
    expect(breakerVerdict(breaker({ tripped: true, error_count: 5 }), NOW)).toMatchObject({ label: 'Tripped', tone: 'danger' });
    expect(breakerVerdict(breaker({ tripped: true, reset_at: new Date(NOW + 1000).toISOString() }), NOW).label).toBe('Tripped');
    const passed = breakerVerdict(breaker({ tripped: true, error_count: 5, reset_at: new Date(NOW - 1000).toISOString() }), NOW);
    expect(passed).toMatchObject({ label: 'Reset time passed', tone: 'warning' });
    expect(passed.detail).toContain('calls are let through');
    expect(breakerVerdict(breaker({ error_count: 1 }), NOW)).toMatchObject({ label: '1 error recorded', tone: 'neutral' });
    expect(breakerVerdict(breaker({ error_count: 3 }), NOW).label).toBe('3 errors recorded');
    expect(breakerVerdict(breaker(), NOW).label).toBe('No errors recorded');
  });

  it('a trip the gateway ignores (trip_ignored) is a warning, never "Tripped"', () => {
    const v = breakerVerdict(breaker({ tripped: false, trip_ignored: true, error_count: 5, tripped_at: new Date(NOW).toISOString(),
      reset_at: new Date(NOW + 23 * 3600_000).toISOString() }), NOW);
    expect(v).toMatchObject({ label: 'Trip ignored', tone: 'warning' });
    expect(v.detail).toContain('lets calls through');
    expect(breakerVerdict(breaker({ tripped: false, trip_ignored: false, error_count: 2 }), NOW).label).toBe('2 errors recorded');
  });

  it('a breaker verdict is never success-toned', () => {
    for (const b of [undefined, breaker(), breaker({ error_count: 2 })]) expect(breakerVerdict(b, NOW).tone).not.toBe('success');
  });
});

describe('key fingerprint', () => {
  it('is the SHA-256 of the SPKI DER, grouped in fours', async () => {
    const p = pem();
    const der = Buffer.from(pemToDer(p));
    const hex = createHash('sha256').update(der).digest('hex');
    const fp = await keyFingerprint(p, webcrypto.subtle as unknown as SubtleCrypto);
    expect(fp).toBe(hex.match(/.{4}/g)!.join(' '));
  });

  it('returns null without WebCrypto (insecure context)', async () => {
    vi.stubGlobal('crypto', { getRandomValues: webcrypto.getRandomValues.bind(webcrypto) });
    try {
      expect(await keyFingerprint(pem())).toBeNull();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

interface Routes { status?: Response | (() => Response); catalog?: Response; breakers?: Response; keys?: Response | (() => Response) }
let routes: Routes;
const KEY_A = pem();
const KEY_B = pem();

const CATALOG = {
  catalog_version: '2026-12-01',
  tools: [
    { name: 'create_pull_request', action_class: 'write', risk_tier: 2, schema: {} },
    { name: 'close_issue', action_class: 'destructive', risk_tier: 3, schema: {} },
    { name: 'list_issues', action_class: 'read', risk_tier: 1, schema: {} },
  ],
};

const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
  if ((init?.method ?? 'GET') !== 'GET') throw new Error('the System page must never write');
  const path = new URL(String(input), 'http://localhost').pathname;
  const pick = (r: Response | (() => Response) | undefined, d: () => Response) => (typeof r === 'function' ? r() : r?.clone() ?? d());
  if (path === '/api/system/status') return pick(routes.status, () => json(200, { health: { status: 200, body: { ok: true } }, ready: { status: 200, body: { ok: true } } }));
  if (path === '/api/catalog') return pick(routes.catalog, () => json(200, CATALOG));
  if (path === '/api/circuit-breakers') return pick(routes.breakers, () => json(200, { circuit_breakers: [] }));
  if (path === '/api/receipt-keys') return pick(routes.keys, () => json(200, { keys: [] }));
  throw new Error(`unexpected ${path}`);
});

beforeEach(() => { routes = {}; fetchMock.mockClear(); vi.stubGlobal('fetch', fetchMock); });
afterEach(() => { vi.unstubAllGlobals(); });

const UNREACHABLE = () => json(502, { error: 'GATEWAY_UNREACHABLE' });

function renderPage() {
  return render(<SWRConfig value={SWR_TEST_CONFIG}><SystemPage /></SWRConfig>);
}
const card = (name: string) => document.querySelector(`[data-system-card="${name}"]`) as HTMLElement;

describe('System page', () => {
  it('shows loading skeletons first', () => {
    routes.status = () => new Promise<Response>(() => {}) as unknown as Response;
    renderPage();
    expect(card('gateway').querySelector('[aria-hidden="true"]')).not.toBeNull();
    expect(card('tools').querySelector('[aria-hidden="true"]')).not.toBeNull();
    expect(card('receipt-keys').querySelector('[aria-hidden="true"]')).not.toBeNull();
  });

  it('M7: loading placeholders are shaped like the loaded rows, so the cards below don’t move', () => {
    routes.status = () => new Promise<Response>(() => {}) as unknown as Response;
    routes.keys = (() => new Promise<Response>(() => {})) as unknown as () => Response;
    renderPage();
    const g = card('gateway').querySelector('[data-gateway-skeleton]')!;
    expect(g).toHaveAttribute('aria-hidden', 'true');
    expect(g.children).toHaveLength(2);
    expect(g).toHaveTextContent('Liveness /health');
    expect(g).toHaveTextContent('Readiness /ready');
    expect(card('gateway')).toHaveTextContent('Liveness and readiness probes');
    const k = card('receipt-keys').querySelector('[data-receipt-keys-skeleton]')!;
    expect(k).toHaveAttribute('aria-hidden', 'true');
    expect(k.querySelectorAll('li')).toHaveLength(1);
  });

  it('gateway responding and ready', async () => {
    renderPage();
    await waitFor(() => expect(card('gateway').querySelector('[data-gateway-check="/ready"]')).toHaveTextContent('Ready'));
    expect(card('gateway').querySelector('[data-gateway-check="/health"]')).toHaveTextContent('Responding');
    expect(card('gateway')).toHaveTextContent('this browser’s clock');
  });

  it('gateway up but not ready (database down)', async () => {
    routes.status = json(200, { health: { status: 200, body: { ok: true } }, ready: { status: 503, body: { ok: false, reason: 'db_unavailable' } } });
    renderPage();
    const ready = await waitFor(() => { const el = card('gateway').querySelector('[data-gateway-check="/ready"]'); expect(el).toHaveTextContent('Not ready'); return el!; });
    expect(ready).toHaveTextContent('database is unreachable');
    expect(card('gateway').querySelector('[data-gateway-check="/health"]')).toHaveTextContent('Responding');
  });

  it('gateway unreachable: every card says so and offers Retry', async () => {
    routes.status = UNREACHABLE(); routes.catalog = UNREACHABLE(); routes.breakers = UNREACHABLE(); routes.keys = UNREACHABLE();
    renderPage();
    for (const name of ['gateway', 'tools', 'receipt-keys']) {
      await waitFor(() => expect(card(name).querySelector('[data-error-kind="unreachable"]')).not.toBeNull());
      expect(within(card(name)).getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    }
  });

  it('other errors show the error state; Retry refetches', async () => {
    routes.catalog = json(500, { error: 'INTERNAL' });
    const user = userEvent.setup();
    renderPage();
    await waitFor(() => expect(card('tools').querySelector('[data-error-kind="error"]')).not.toBeNull());
    routes.catalog = json(200, CATALOG);
    await user.click(within(card('tools')).getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(card('tools').querySelectorAll('[data-tool-row]')).toHaveLength(3));
  });

  it('tools table: breaker states per tool, catalog version, no allowlists', async () => {
    routes.breakers = json(200, {
      circuit_breakers: [
        breaker({ tool_name: 'close_issue', tripped: true, error_count: 5, tripped_at: new Date(Date.now() - 60_000).toISOString(), reset_at: new Date(Date.now() + 600_000).toISOString() }),
        breaker({ tool_name: 'create_pull_request', error_count: 2, last_error_at: new Date().toISOString() }),
        breaker({ tool_name: 'old_tool', tripped: true, error_count: 9, reset_at: new Date(Date.now() - 60_000).toISOString() }),
      ],
    });
    renderPage();
    await waitFor(() => expect(card('tools').querySelectorAll('[data-tool-row]')).toHaveLength(4));
    const status = (t: string) => card('tools').querySelector(`[data-tool-row="${t}"] [data-breaker-status]`)!.getAttribute('data-breaker-status');
    expect(status('close_issue')).toBe('Tripped');
    expect(status('create_pull_request')).toBe('2 errors recorded');
    expect(status('list_issues')).toBe('No errors recorded');
    expect(status('old_tool')).toBe('Reset time passed');
    expect(card('tools').querySelector('[data-tool-row="old_tool"]')).toHaveTextContent('Not in the current catalog');
    expect(card('tools').querySelector('[data-catalog-version]')).toHaveTextContent('2026-12-01');
    expect(document.body.textContent).not.toMatch(/allowlist|allowed resources|healthy/i);
  });

  it.each<[string, CircuitBreaker[], string]>([
    ['none tripped', [], '0 circuit breakers tripped'],
    ['one tripped, one reset time passed (not counted)', [
      breaker({ tool_name: 'close_issue', tripped: true, error_count: 5 }),
      breaker({ tool_name: 'list_issues', tripped: true, error_count: 5, reset_at: new Date(Date.now() - 60_000).toISOString() }),
    ], '1 circuit breaker tripped'],
    ['two tripped', [
      breaker({ tool_name: 'close_issue', tripped: true, error_count: 5 }),
      breaker({ tool_name: 'create_pull_request', tripped: true, error_count: 5, reset_at: new Date(Date.now() + 600_000).toISOString() }),
    ], '2 circuit breakers tripped'],
  ])('header count names tripped circuit breakers only: %s', async (_label, circuit_breakers, text) => {
    routes.breakers = json(200, { circuit_breakers });
    renderPage();
    await waitFor(() => expect(card('tools').querySelector('[data-breakers-tripped]')).toHaveTextContent(text));
    expect(card('tools').querySelector('[data-breakers-tripped]')!.textContent).toBe(text);
    expect(card('tools')).not.toHaveTextContent(/blocking/);
  });

  it('a full 64-character catalog version is shown whole and may break anywhere', async () => {
    const version = 'a1b2c3d4e5f6'.repeat(5) + 'abcd';
    expect(version).toHaveLength(64);
    routes.catalog = json(200, { ...CATALOG, catalog_version: version });
    renderPage();
    const el = await waitFor(() => { const e = card('tools').querySelector('[data-catalog-version]'); expect(e).toHaveTextContent(version); return e as HTMLElement; });
    expect(el.textContent).toBe(version);
    expect(el.className).toContain('[overflow-wrap:anywhere]');
    expect(el.parentElement!.className).toContain('min-w-0');
  });

  it('empty catalog', async () => {
    routes.catalog = json(200, { catalog_version: 'v0', tools: [] });
    renderPage();
    expect(await within(card('tools')).findByText('The catalog has no tools.')).toBeInTheDocument();
  });

  it('receipt keys: not configured', async () => {
    renderPage();
    await waitFor(() => expect(card('receipt-keys').querySelector('[data-no-receipt-keys]')).toHaveTextContent('Receipt signing isn’t configured'));
  });

  it('receipt keys: listed with active state and fingerprint', async () => {
    vi.stubGlobal('crypto', webcrypto);
    routes.keys = json(200, { keys: [{ id: 'k2', public_key_pem: KEY_B, active: true }, { id: 'k1', public_key_pem: KEY_A, active: false }] });
    renderPage();
    await waitFor(() => expect(card('receipt-keys').querySelectorAll('[data-receipt-key]')).toHaveLength(2));
    const k2 = card('receipt-keys').querySelector('[data-receipt-key="k2"]') as HTMLElement;
    const k1 = card('receipt-keys').querySelector('[data-receipt-key="k1"]') as HTMLElement;
    expect(k2).toHaveTextContent('Active: signs new receipts');
    expect(k1).toHaveTextContent('Older key: verifies past receipts');
    const expected = createHash('sha256').update(Buffer.from(pemToDer(KEY_B))).digest('hex').match(/.{4}/g)!.join(' ');
    await waitFor(() => expect(k2.querySelector('[data-key-fingerprint]')).toHaveTextContent(`SHA-256 ${expected}`));
    expect(within(k2).getByRole('button', { name: /Copy key fingerprint/ })).toBeInTheDocument();
  });

  it('only ever GETs', async () => {
    renderPage();
    await waitFor(() => expect(card('tools').querySelectorAll('[data-tool-row]')).toHaveLength(3));
    for (const [, init] of fetchMock.mock.calls) expect(init?.method ?? 'GET').toBe('GET');
  });
});
