import { render, screen, fireEvent, waitFor, within, act } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import type { ReactNode } from 'react';
import { ThemeProvider } from 'next-themes';

vi.mock('next/navigation', () => ({
  usePathname: () => '/',
  useRouter: () => ({ push: vi.fn() }),
}));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));
const hardNavigate = vi.fn();
vi.mock('@/lib/hardNavigate', () => ({ hardNavigate: (url: string) => hardNavigate(url) }));

import { BrandLoaderProvider, LOADER_MAX_VISIBLE_MS } from '@/components/brand/BrandLoaderProvider';
import { ToastProvider } from '@/components/ui/Toast';
import { Sidebar } from '@/components/layout/Sidebar';

function App() {
  return (
    <ThemeProvider attribute="class" defaultTheme="light">
      <BrandLoaderProvider>
        <ToastProvider><Sidebar /></ToastProvider>
      </BrandLoaderProvider>
    </ThemeProvider>
  );
}

const loaderState = () => document.querySelector('[data-brand-loader]')?.getAttribute('data-brand-loader') ?? 'gone';

/** What POST /api/auth/logout does in this test. */
let logout: () => Promise<Response>;
const logoutCalls = () => vi.mocked(fetch).mock.calls.filter(([u]) => String(u) === '/api/auth/logout');

async function renderReady() {
  render(<App />);
  await waitFor(() => expect(loaderState()).not.toBe('visible'), { timeout: 3000 });
  const aside = screen.getByRole('complementary', { name: 'Sidebar' });
  return within(aside).getByRole('button', { name: /Sign out|Signing out/ });
}

function pageShowFromBfcache() {
  act(() => { window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true })); });
}

beforeEach(() => {
  hardNavigate.mockClear();
  logout = async () => new Response('{}', { status: 200 });
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    if (String(input) === '/api/auth/logout') return logout();
    return new Response(JSON.stringify({ circuit_breakers: [] }), { status: 200 });
  }));
});
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('sign out', () => {
  it('success: full page load to /login, loader stays up past the 8s page-change timeout', async () => {
    const button = await renderReady();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });

    fireEvent.click(button);
    expect(loaderState()).toBe('visible');
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith('/login'));
    expect(logoutCalls()).toHaveLength(1);
    expect(logoutCalls()[0][1]).toMatchObject({ method: 'POST' });

    // /login may take a while to arrive; the old page must not show meanwhile.
    await act(async () => { await vi.advanceTimersByTimeAsync(LOADER_MAX_VISIBLE_MS + 2000); });
    expect(loaderState()).toBe('visible');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('slow success (logout takes over 8s): loader stays up the whole time, then navigates', async () => {
    let finish!: (r: Response) => void;
    logout = () => new Promise<Response>(r => { finish = r; });
    const button = await renderReady();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });

    fireEvent.click(button);
    await act(async () => { await vi.advanceTimersByTimeAsync(LOADER_MAX_VISIBLE_MS + 1000); });
    expect(loaderState()).toBe('visible');
    expect(hardNavigate).not.toHaveBeenCalled();
    expect(button).toBeDisabled();

    await act(async () => { finish(new Response('{}', { status: 200 })); });
    await waitFor(() => expect(hardNavigate).toHaveBeenCalledWith('/login'));
    expect(loaderState()).toBe('visible');
  });

  it.each([
    ['a non-ok response', () => Promise.resolve(new Response('{}', { status: 500 }))],
    ['a network error', () => Promise.reject(new TypeError('Failed to fetch'))],
  ])('failure (%s): loader hides, stays on the page, "Sign out failed" toast', async (_label, impl) => {
    logout = impl;
    const button = await renderReady();

    fireEvent.click(button);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Sign out failed');
    await waitFor(() => expect(loaderState()).not.toBe('visible'));
    expect(hardNavigate).not.toHaveBeenCalled();
    // The session is still active, so the user can try again.
    await waitFor(() => expect(button).toBeEnabled());
    expect(button).toHaveTextContent('Sign out');
  });

  it('a page restored from the bfcache (Back after sign-out) does not keep the loader or "Signing out…"', async () => {
    const button = await renderReady();
    fireEvent.click(button);
    await waitFor(() => expect(hardNavigate).toHaveBeenCalled());
    expect(loaderState()).toBe('visible');
    expect(button).toHaveTextContent('Signing out…');

    pageShowFromBfcache();
    await waitFor(() => expect(loaderState()).not.toBe('visible'));
    expect(button).toBeEnabled();
    expect(button).toHaveTextContent('Sign out');
  });

  it('a normal (non-bfcache) pageshow does not hide a loader that is up', async () => {
    const button = await renderReady();
    fireEvent.click(button);
    await waitFor(() => expect(hardNavigate).toHaveBeenCalled());
    act(() => { window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: false })); });
    expect(loaderState()).toBe('visible');
  });
});
