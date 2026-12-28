import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn() }) }));
// Links don't navigate in tests; the click handlers still run.
vi.mock('next/link', () => ({
  default: ({ href, onClick, children, ...rest }: { href: string; onClick?: (e: React.MouseEvent) => void; children: ReactNode }) => (
    <a href={href} {...rest} onClick={(e) => { onClick?.(e); e.preventDefault(); }}>{children}</a>
  ),
}));

import { Sidebar } from '@/components/layout/Sidebar';

// A plain mouse click on a sidebar link must not leave focus on it (the browser would then
// show its focus-visible ring at the next key press). Everything else keeps focus as before.

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ circuit_breakers: [] }), { status: 200 })));
});
afterEach(() => { vi.unstubAllGlobals(); });

const aside = () => screen.getByRole('complementary', { name: 'Sidebar' });
const link = (name: string) => within(aside()).getByRole('link', { name });

describe('sidebar links: focus after a click', () => {
  it('a plain mouse click leaves no focus on the link, so a key press shows no ring', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const history = link('History');
    await user.click(history);
    expect(history).not.toHaveFocus();
    expect(document.activeElement).toBe(document.body);
    await user.keyboard('{Shift}');
    expect(history).not.toHaveFocus();
  });

  it('the current page link too', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    await user.click(link('Queue'));
    expect(link('Queue')).not.toHaveFocus();
  });

  it('Tab then Enter keeps focus on the link', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const history = link('History');
    link('Queue').focus();
    await user.tab();
    expect(history).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(history).toHaveFocus();
  });

  it('a click with no pointer down (assistive technology) keeps focus', () => {
    render(<Sidebar />);
    const history = link('History');
    history.focus();
    fireEvent.click(history, { detail: 0 });
    expect(history).toHaveFocus();
    fireEvent.click(history, { detail: 1 }); // no mouse pointerdown before it
    expect(history).toHaveFocus();
  });

  it('a mouse press followed later by keyboard Enter keeps focus', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const history = link('History');
    fireEvent.pointerDown(history, { pointerType: 'mouse', button: 0 }); // pressed, then dragged away: no click
    history.focus();
    await user.keyboard('{Enter}');
    expect(history).toHaveFocus();
  });

  it.each([
    ['ctrl', '{Control>}', '{/Control}'],
    ['cmd', '{Meta>}', '{/Meta}'],
    ['shift', '{Shift>}', '{/Shift}'],
    ['alt', '{Alt>}', '{/Alt}'],
  ])('a %s-click keeps focus on the link as before', async (_k, down, up) => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const history = link('History');
    await user.keyboard(down);
    await user.click(history);
    await user.keyboard(up);
    expect(history).toHaveFocus();
  });

  it('a middle click keeps focus as before (it fires no click)', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const history = link('History');
    await user.pointer({ keys: '[MouseMiddle]', target: history });
    expect(history).toHaveFocus();
  });

  it('touch and pen taps keep focus as before', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const history = link('History');
    await user.pointer({ keys: '[TouchA]', target: history });
    expect(history).toHaveFocus();
    (document.activeElement as HTMLElement).blur();
    fireEvent.pointerDown(history, { pointerType: 'pen', button: 0 });
    history.focus();
    fireEvent.click(history, { detail: 1 });
    expect(history).toHaveFocus();
  });

  it('focus-visible styles are unchanged on every nav link', () => {
    render(<Sidebar />);
    for (const name of ['Queue', 'History', 'Audit log', 'System health']) {
      expect(link(name).className).toContain('focus-visible:ring-2');
      expect(link(name).className).toContain('focus-visible:ring-focus');
    }
  });
});

describe('navigation drawer: focus after following a link', () => {
  async function openDrawer(user: ReturnType<typeof userEvent.setup>) {
    const menu = screen.getByRole('button', { name: 'Open navigation' });
    await user.click(menu);
    const drawer = screen.getByRole('dialog', { name: 'Navigation' });
    await waitFor(() => expect(drawer).toHaveFocus());
    return { menu, drawer };
  }

  it('mouse click: the drawer closes and focus returns to the menu button', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const { menu, drawer } = await openDrawer(user);
    await user.click(within(drawer).getByRole('link', { name: 'History' }));
    expect(menu).toHaveAttribute('aria-expanded', 'false');
    await waitFor(() => expect(menu).toHaveFocus());
  });

  it('keyboard: Tab order inside the drawer is unchanged, and Enter closes it with focus on the menu button', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const { menu, drawer } = await openDrawer(user);
    await user.tab();
    expect(within(drawer).getByRole('button', { name: 'Close navigation' })).toHaveFocus();
    await user.tab();
    expect(within(drawer).getByRole('link', { name: 'Queue' })).toHaveFocus();
    await user.tab();
    const history = within(drawer).getByRole('link', { name: 'History' });
    expect(history).toHaveFocus();
    await user.keyboard('{Enter}');
    expect(menu).toHaveAttribute('aria-expanded', 'false');
    await waitFor(() => expect(menu).toHaveFocus());
  });
});
