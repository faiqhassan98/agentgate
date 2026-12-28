import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import type { ReactNode } from 'react';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ThemeProvider } from 'next-themes';
import { SWRConfig } from 'swr';

let mockPath = '/history';
vi.mock('next/navigation', () => ({
  usePathname: () => mockPath,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock('next/link', () => ({
  default: ({ href, onClick, children, ...rest }: { href: string; onClick?: (e: React.MouseEvent) => void; children: ReactNode }) => (
    <a href={href} {...rest} onClick={(e) => { onClick?.(e); e.preventDefault(); }}>{children}</a>
  ),
}));

import { BrandLoaderProvider } from '@/components/brand/BrandLoaderProvider';
import { HistoryDetailPanel } from '@/components/history/HistoryDetailPanel';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';
import type { HistoryRun } from '@/lib/historyRuns';

// ---------------------------------------------------------------------------
// 1. Light-theme contrast: success / warning text on every background it sits on
// ---------------------------------------------------------------------------

const CSS = readFileSync(join(__dirname, '../app/globals.css'), 'utf8');
const LIGHT = CSS.slice(CSS.indexOf(':root {'), CSS.indexOf('.dark {'));

function token(name: string): [number, number, number] {
  const line = LIGHT.split('\n').find(l => l.trim().startsWith(`--${name}:`));
  if (!line) throw new Error(`no light token --${name}`);
  const [r, g, b] = line.split(':')[1]!.split(';')[0]!.trim().split(' ').map(Number);
  return [r!, g!, b!];
}
const lin = (c: number) => { const s = c / 255; return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
const lum = ([r, g, b]: number[]) => 0.2126 * lin(r!) + 0.7152 * lin(g!) + 0.0722 * lin(b!);
const ratio = (a: number[], b: number[]) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x! + 0.05) / (y! + 0.05); };
const over = (fg: number[], alpha: number, bg: number[]) => fg.map((c, i) => Math.round(c * alpha + bg[i]! * (1 - alpha)));

/** Highest tint opacity used for a token anywhere in the UI (e.g. bg-success/15 → 0.15). */
function maxTint(name: string): number {
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const f of readdirSync(dir)) {
      const p = join(dir, f);
      if (statSync(p).isDirectory()) walk(p); else if (/\.tsx?$/.test(f)) files.push(p);
    }
  };
  for (const d of ['components', 'app', 'lib']) walk(join(__dirname, '..', d));
  let max = 0;
  for (const f of files) {
    for (const m of readFileSync(f, 'utf8').matchAll(new RegExp(`bg-${name}/(\\d{1,3})`, 'g'))) max = Math.max(max, Number(m[1]) / 100);
  }
  return max;
}

describe('light theme status text contrast (WCAG AA 4.5:1)', () => {
  const surface = token('surface');
  const bases: Record<string, number[]> = {
    surface,
    canvas: token('canvas'),
    'surface-2 / sidebar / hovered row': token('surface-2'),
    'selected row (brand-violet/10)': over(token('brand-violet'), 0.1, surface),
  };

  it.each(['success', 'warning', 'danger'])('%s text passes on every base, plain and under its own tints', (name) => {
    const fg = token(name);
    const tints = [0, 0.1, maxTint(name)];
    for (const [label, base] of Object.entries(bases)) {
      for (const a of tints) {
        const bg = a ? over(fg, a, base) : base;
        const r = ratio(fg, bg);
        expect({ name, label, tint: a, ok: r >= 4.5, r: r.toFixed(2) }).toMatchObject({ ok: true });
      }
    }
  });

  it.each(['success', 'warning', 'danger'])('text, muted text and labels stay readable on the %s banner tint (chain banner facts)', (name) => {
    const tint = over(token(name), 0.1, token('canvas'));
    for (const fg of ['fg', 'fg-muted']) {
      const r = ratio(token(fg), tint);
      expect({ name, fg, ok: r >= 4.5, r: r.toFixed(2) }).toMatchObject({ ok: true });
    }
  });

  it('History secondary text (folded "Decided at", "—" placeholders) uses fg-muted, readable on the selected row', () => {
    const selected = bases['selected row (brand-violet/10)']!;
    const muted = ratio(token('fg-muted'), selected);
    expect({ fg: 'fg-muted', ok: muted >= 4.5, r: muted.toFixed(2) }).toMatchObject({ ok: true });
    // Why not fg-subtle: it falls just short on the selected row.
    expect(ratio(token('fg-subtle'), selected)).toBeLessThan(4.5);

    const table = readFileSync(join(__dirname, '../components/history/HistoryTable.tsx'), 'utf8');
    expect(table).not.toMatch(/text-fg-subtle/);
    expect(table).toMatch(/className="hidden whitespace-nowrap tabular-nums text-fg-muted md:max-xl:block"/);
    expect(table.match(/className="text-fg-muted">—</g)).toHaveLength(2);
  });

  it('uses the darker light-theme tokens; the dark theme is unchanged', () => {
    expect(token('success')).toEqual([22, 101, 52]);
    expect(token('warning')).toEqual([146, 64, 14]);
    const DARK = CSS.slice(CSS.indexOf('.dark {'));
    expect(DARK).toMatch(/--success: 57 255 106;/);
    expect(DARK).toMatch(/--warning: 245 158 11;/);
  });
});

// ---------------------------------------------------------------------------
// 4. "View in audit log" shows the brand loader like Sidebar navigation
// ---------------------------------------------------------------------------

const RUN: HistoryRun = {
  id: '00000000-0000-4000-8000-000000000001',
  correlation_id: '00000000-0000-4000-9000-000000000001',
  tool_name: 'create_issue', actor_id: 'agent-001', current_state: 'executed', risk_tier: 1,
  ttl_expires_at: null, created_at: '2026-01-01T00:00:00.000Z', updated_at: '2026-01-01T00:01:00.000Z',
  approved_by: 'approver-001', target: 'acme/widgets', decided_by: 'approver-001', decided_at: '2026-01-01T00:00:30.000Z',
};

function App() {
  return (
    <ThemeProvider attribute="class" defaultTheme="light">
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
        <BrandLoaderProvider>
          <h1 id={PAGE_HEADING_ID} tabIndex={-1}>History</h1>
          <HistoryDetailPanel run={RUN} isOpen onClose={() => {}} />
        </BrandLoaderProvider>
      </SWRConfig>
    </ThemeProvider>
  );
}

const loaderState = () => document.querySelector('[data-brand-loader]')?.getAttribute('data-brand-loader') ?? 'gone';

async function renderReady() {
  const utils = render(<App />);
  await waitFor(() => expect(loaderState()).not.toBe('visible'), { timeout: 3000 });
  const link = await screen.findByRole('link', { name: /View in audit log/ });
  return { ...utils, link };
}

beforeEach(() => {
  mockPath = '/history';
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ events: [], next_cursor: null }), { status: 200 })));
});
afterEach(() => { vi.unstubAllGlobals(); });

describe('"View in audit log" page-change loader', () => {
  it('links to Audit filtered by the run, shows the loader on a plain click, and hides once the route changes', async () => {
    const { link, rerender } = await renderReady();
    expect(link).toHaveAttribute('href', `/audit?correlation_id=${RUN.correlation_id}`);
    fireEvent.click(link);
    expect(loaderState()).toBe('visible');
    mockPath = '/audit';
    rerender(<App />);
    await waitFor(() => expect(loaderState()).not.toBe('visible'));
  });

  it.each([
    ['ctrl', { ctrlKey: true }],
    ['cmd', { metaKey: true }],
    ['shift', { shiftKey: true }],
    ['middle button', { button: 1 }],
  ])('does not show for a %s click (opens elsewhere)', async (_label, init) => {
    const { link } = await renderReady();
    fireEvent.click(link, init);
    expect(loaderState()).not.toBe('visible');
  });
});
