import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderToString } from 'react-dom/server';
import { useState } from 'react';
import { Panel } from '@/components/ui/Panel';

// The sheet and backdrop are position:fixed. Rendered inside a parent with
// space-y-* they picked up its margin-top (16px down, bottom cut off on
// History). They now render through a portal, so no parent's layout reaches them.

function SpacedParent({ initiallyOpen = false }: { initiallyOpen?: boolean }) {
  const [open, setOpen] = useState(initiallyOpen);
  return (
    <div className="space-y-4" data-testid="spaced">
      <div>first child</div>
      <button type="button" onClick={() => setOpen(true)}>Open</button>
      <Panel open={open} onClose={() => setOpen(false)} title="run">
        <button type="button">Inside</button>
      </Panel>
    </div>
  );
}

describe('Panel portal', () => {
  it('renders the backdrop and sheet as direct children of <body>, outside the spaced parent', () => {
    render(<SpacedParent />);
    const spaced = screen.getByTestId('spaced');
    const backdrop = document.querySelector('[data-panel-backdrop]')!;
    const sheet = document.querySelector('[role="dialog"][aria-modal="true"]')!;
    for (const el of [backdrop, sheet]) {
      expect(el).not.toBeNull();
      expect(spaced.contains(el)).toBe(false);
      expect(el.parentElement).toBe(document.body);
    }
    expect(sheet.className).toMatch(/\bfixed\b/);
    expect(sheet.className).toMatch(/\btop-0\b/);
    expect(sheet.className).toMatch(/\bh-full\b/);
    expect(backdrop.className).toMatch(/\binset-0\b/);
  });

  it('keeps the trap, Escape and return focus across the portal', async () => {
    const user = userEvent.setup();
    render(<SpacedParent />);
    await user.click(screen.getByRole('button', { name: 'Open' }));
    const sheet = screen.getByRole('dialog', { name: 'run' });
    expect(sheet).toHaveFocus();
    await user.tab();
    await user.tab();
    await user.tab();
    expect(sheet.contains(document.activeElement)).toBe(true);
    await user.keyboard('{Escape}');
    expect(screen.getByRole('button', { name: 'Open' })).toHaveFocus();
  });

  it('a panel that mounts already open still takes focus', async () => {
    render(<SpacedParent initiallyOpen />);
    await waitFor(() => expect(screen.getByRole('dialog', { name: 'run' })).toHaveFocus());
  });

  it('server render outputs nothing for it and does not throw', () => {
    const html = renderToString(<SpacedParent initiallyOpen />);
    expect(html).toContain('first child');
    expect(html).not.toContain('data-panel-backdrop');
  });

  it('unmounting removes it from <body>', () => {
    const { unmount } = render(<SpacedParent initiallyOpen />);
    expect(document.querySelector('[data-panel-backdrop]')).not.toBeNull();
    unmount();
    expect(document.querySelector('[data-panel-backdrop]')).toBeNull();
  });
});
