import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render } from '@testing-library/react';
import { Panel } from '@/components/ui/Panel';
import { Modal } from '@/components/ui/Modal';

// The page keeps its scrollbar's space (scrollbar-gutter: stable on html), so
// switching History tabs, Load more or opening a panel never shifts it. Fixed
// layers can't paint into that space, so globals.css colours the root
// background to match whatever overlay is up; these tests pin the hooks the
// CSS selects on. Checked in Chrome with classic scrollbars at 390 and 1440.

const css = readFileSync(join(__dirname, '..', 'app', 'globals.css'), 'utf8');
const rule = (selector: string) => {
  const at = css.indexOf(`${selector} {`);
  expect(at, selector).toBeGreaterThan(-1);
  return css.slice(at, css.indexOf('}', at));
};

describe('scrollbar gutter', () => {
  it('reserves the scrollbar space on html', () => {
    expect(rule('  html')).toContain('scrollbar-gutter: stable;');
  });

  it('fills the reserved space to match the panel, the backdrops and the loader', () => {
    expect(rule('html:has([data-panel-backdrop][data-open])')).toContain('rgb(var(--surface))');
    expect(rule('html:has([data-drawer-backdrop][data-open])')).toContain('color-mix(in srgb, rgb(var(--canvas)) 50%, black)');
    expect(css).toContain('html:has([data-modal-backdrop]),');
    expect(rule('html:has([data-panel-backdrop][data-open]):has([data-modal-backdrop])')).toContain('color-mix(in srgb, rgb(var(--surface)) 50%, black)');
    expect(rule("html:has([data-brand-loader='visible']):not(#_)")).toContain('#0e0e10');
  });

  it('drops it on the login page, which never scrolls the page', () => {
    expect(rule('html:has([data-login-page])')).toContain('scrollbar-gutter: auto;');
    expect(readFileSync(join(__dirname, '..', 'app', 'login', 'page.tsx'), 'utf8')).toContain('data-login-page=""');
  });

  it('the panel backdrop says when it is open; the modal backdrop exists only while open', () => {
    const { rerender } = render(<Panel open onClose={() => {}} title="t">x</Panel>);
    expect(document.querySelector('[data-panel-backdrop]')).toHaveAttribute('data-open', 'true');
    rerender(<Panel open={false} onClose={() => {}} title="t">x</Panel>);
    expect(document.querySelector('[data-panel-backdrop]')).not.toHaveAttribute('data-open');

    const m = render(<Modal open onClose={() => {}} title="Palette">x</Modal>);
    expect(document.querySelector('[data-modal-backdrop]')).not.toBeNull();
    m.rerender(<Modal open={false} onClose={() => {}} title="Palette">x</Modal>);
    expect(document.querySelector('[data-modal-backdrop]')).toBeNull();
  });

  it('the drawer backdrop says when it is open', () => {
    const src = readFileSync(join(__dirname, '..', 'components', 'layout', 'Sidebar.tsx'), 'utf8');
    expect(src).toMatch(/data-drawer-backdrop=""\s{1,20}data-open=\{open \|\| undefined\}/);
  });
});
