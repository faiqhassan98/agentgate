import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi, beforeEach, afterEach } from 'vitest';
import { useState, type ReactNode } from 'react';
import { Panel } from '@/components/ui/Panel';

vi.mock('next/navigation', () => ({
  usePathname: () => '/',
  useRouter: () => ({ push: vi.fn() }),
}));
vi.mock('next/link', () => ({
  default: ({ href, onClick, children, ...rest }: { href: string; onClick?: (e: React.MouseEvent) => void; children: ReactNode }) => (
    <a href={href} {...rest} onClick={(e) => { onClick?.(e); e.preventDefault(); }}>{children}</a>
  ),
}));

import { Sidebar } from '@/components/layout/Sidebar';

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ circuit_breakers: [] }), { status: 200 })));
});
afterEach(() => { vi.unstubAllGlobals(); });

function PanelHarness({ onCloseSpy, dismissible = true }: { onCloseSpy: () => void; dismissible?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>Open panel</button>
      <Panel
        open={open}
        onClose={() => { onCloseSpy(); setOpen(false); }}
        title="Panel title"
        dismissible={dismissible}
      >
        <button type="button">First inside</button>
        <a href="#somewhere">Last inside</a>
      </Panel>
    </>
  );
}

describe('Panel keyboard behaviour', () => {
  it('moves focus in, traps Tab both ways, closes on Escape and returns focus to the opener', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<PanelHarness onCloseSpy={onClose} />);
    const opener = screen.getByRole('button', { name: 'Open panel' });

    await user.click(opener);
    const dialog = screen.getByRole('dialog', { name: 'Panel title' });
    await waitFor(() => expect(dialog).toHaveFocus());

    const close = within(dialog).getByRole('button', { name: 'Close panel' });
    const last = within(dialog).getByRole('link', { name: 'Last inside' });

    await user.tab();
    expect(close).toHaveFocus();
    await user.tab();
    expect(within(dialog).getByRole('button', { name: 'First inside' })).toHaveFocus();
    await user.tab();
    expect(last).toHaveFocus();
    await user.tab();                       // wraps from last to first
    expect(close).toHaveFocus();
    await user.tab({ shift: true });        // wraps from first to last
    expect(last).toHaveFocus();

    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(opener).toHaveFocus());
  });

  it('the close button and backdrop close it too', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const { container } = render(<PanelHarness onCloseSpy={onClose} />);

    await user.click(screen.getByRole('button', { name: 'Open panel' }));
    await user.click(screen.getByRole('button', { name: 'Close panel' }));
    expect(onClose).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Open panel' }));
    await user.click(container.querySelector('[data-panel-backdrop]')!);
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('when not dismissible, Escape, backdrop and the close button do nothing', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const { container } = render(<PanelHarness onCloseSpy={onClose} dismissible={false} />);

    await user.click(screen.getByRole('button', { name: 'Open panel' }));
    await user.keyboard('{Escape}');
    await user.click(container.querySelector('[data-panel-backdrop]')!);
    await user.click(screen.getByRole('button', { name: 'Close panel' }));
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Close panel' })).toHaveAttribute('aria-disabled', 'true');
  });
});

describe('Navigation drawer keyboard behaviour', () => {
  it('opens from the menu button, traps focus, closes on Escape and returns focus to the menu button', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const menu = screen.getByRole('button', { name: 'Open navigation' });
    expect(menu).toHaveAttribute('aria-expanded', 'false');

    await user.click(menu);
    expect(menu).toHaveAttribute('aria-expanded', 'true');
    const drawer = screen.getByRole('dialog', { name: 'Navigation' });
    await waitFor(() => expect(drawer).toHaveFocus());

    const closeBtn = within(drawer).getByRole('button', { name: 'Close navigation' });
    const signOut = within(drawer).getByRole('button', { name: /sign out/i });
    signOut.focus();
    await user.tab();                       // last → first
    expect(closeBtn).toHaveFocus();
    await user.tab({ shift: true });        // first → last
    expect(signOut).toHaveFocus();

    await user.keyboard('{Escape}');
    expect(menu).toHaveAttribute('aria-expanded', 'false');
    await waitFor(() => expect(menu).toHaveFocus());
  });

  it('closes when a nav link is followed', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const menu = screen.getByRole('button', { name: 'Open navigation' });
    await user.click(menu);
    const drawer = screen.getByRole('dialog', { name: 'Navigation' });
    await user.click(within(drawer).getByRole('link', { name: 'History' }));
    expect(menu).toHaveAttribute('aria-expanded', 'false');
  });
});

describe('Sidebar', () => {
  it('marks the current page and keeps link names when collapsed', async () => {
    const user = userEvent.setup();
    render(<Sidebar />);
    const aside = screen.getByRole('complementary', { name: 'Sidebar' });
    expect(within(aside).getByRole('link', { name: 'Queue' })).toHaveAttribute('aria-current', 'page');
    expect(within(aside).getByRole('link', { name: 'History' })).not.toHaveAttribute('aria-current');

    await user.click(within(aside).getByRole('button', { name: 'Collapse sidebar' }));
    expect(within(aside).getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute('aria-expanded', 'false');
    for (const name of ['Queue', 'History', 'Audit log']) {
      expect(within(aside).getByRole('link', { name })).toBeInTheDocument();
    }
    expect(within(aside).getByRole('button', { name: 'Sign out' })).toBeInTheDocument();
  });
});
