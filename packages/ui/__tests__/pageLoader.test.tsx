import { render, screen, fireEvent, waitFor, within, act } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import type { ReactNode } from 'react';
import { ThemeProvider } from 'next-themes';

let mockPath = '/';
vi.mock('next/navigation', () => ({
  usePathname: () => mockPath,
  useRouter: () => ({ push: vi.fn() }),
}));
vi.mock('next/link', () => ({
  default: ({ href, onClick, children, ...rest }: { href: string; onClick?: (e: React.MouseEvent) => void; children: ReactNode }) => (
    <a href={href} {...rest} onClick={(e) => { onClick?.(e); e.preventDefault(); }}>{children}</a>
  ),
}));

import { BrandLoaderProvider, LOADER_MAX_VISIBLE_MS } from '@/components/brand/BrandLoaderProvider';
import { Sidebar } from '@/components/layout/Sidebar';

function App() {
  return (
    <ThemeProvider attribute="class" defaultTheme="light">
      <BrandLoaderProvider><Sidebar /></BrandLoaderProvider>
    </ThemeProvider>
  );
}

const loaderState = () => document.querySelector('[data-brand-loader]')?.getAttribute('data-brand-loader') ?? 'gone';

async function renderReady() {
  const utils = render(<App />);
  // The initial-load loader hides on its own (~900 ms).
  await waitFor(() => expect(loaderState()).not.toBe('visible'), { timeout: 3000 });
  const aside = screen.getByRole('complementary', { name: 'Sidebar' });
  return { ...utils, link: (name: string) => within(aside).getByRole('link', { name }) };
}

beforeEach(() => {
  mockPath = '/';
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ circuit_breakers: [] }), { status: 200 })));
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('page-change loader', () => {
  it('shows on a plain click to another page and hides once the route changes', async () => {
    const { link, rerender } = await renderReady();
    fireEvent.click(link('History'));
    expect(loaderState()).toBe('visible');

    // Route lands (the provider hides on any pathname change, so this also
    // covers a page that rendered an error boundary).
    mockPath = '/history';
    rerender(<App />);
    await waitFor(() => expect(loaderState()).not.toBe('visible'));
  });

  it('does not show for the current page', async () => {
    const { link } = await renderReady();
    fireEvent.click(link('Queue'));
    expect(loaderState()).not.toBe('visible');
  });

  it.each([
    ['ctrl', { ctrlKey: true }],
    ['cmd', { metaKey: true }],
    ['shift', { shiftKey: true }],
    ['middle button', { button: 1 }],
  ])('does not show for a %s click', async (_label, init) => {
    const { link } = await renderReady();
    fireEvent.click(link('History'), init);
    expect(loaderState()).not.toBe('visible');
  });

  it('always hides, even if the route never changes', async () => {
    const { link } = await renderReady();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    fireEvent.click(link('Audit log'));
    expect(loaderState()).toBe('visible');
    await act(async () => { await vi.advanceTimersByTimeAsync(LOADER_MAX_VISIBLE_MS); });
    expect(loaderState()).not.toBe('visible');
  });
});
