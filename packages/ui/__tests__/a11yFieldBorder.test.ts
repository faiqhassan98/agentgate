import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// Accessibility round, A3 (WCAG 1.4.11): text fields' outline is at least 3:1
// against every background they sit on, in both themes.

const root = join(__dirname, '..');
const css = readFileSync(join(root, 'app', 'globals.css'), 'utf8');

function block(selector: ':root' | '.dark'): string {
  const start = css.indexOf(`${selector} {`);
  return css.slice(start, css.indexOf('}', start));
}
function token(selector: ':root' | '.dark', name: string): [number, number, number] {
  const m = block(selector).match(new RegExp(`--${name}:\\s*(\\d{1,3}) (\\d{1,3}) (\\d{1,3});`));
  if (!m) throw new Error(`--${name} missing in ${selector}`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}
const lum = (rgb: number[]) => {
  const [r, g, b] = rgb.map(c => { const s = c / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
};
const ratio = (a: number[], b: number[]) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x! + 0.05) / (y! + 0.05); };
const mix = (fg: number[], bg: number[], alpha: number) => fg.map((c, i) => Math.round(alpha * c + (1 - alpha) * bg[i]!));

describe('--field-border', () => {
  it.each([':root', '.dark'] as const)('%s: at least 3:1 on canvas, surface, surface-2 and the danger tint', (theme) => {
    const field = token(theme, 'field-border');
    const backgrounds = {
      canvas: token(theme, 'canvas'),
      surface: token(theme, 'surface'),
      'surface-2': token(theme, 'surface-2'),
      // The type-to-confirm box: bg-danger/5 over the panel surface.
      'danger/5': mix(token(theme, 'danger'), token(theme, 'surface'), 0.05),
    };
    for (const [name, bg] of Object.entries(backgrounds)) {
      expect([name, ratio(field, bg) >= 3]).toEqual([name, true]);
    }
  });

  it('the old line-strong outline did not reach 3:1 (why the token exists)', () => {
    expect(ratio(token(':root', 'line-strong'), token(':root', 'surface'))).toBeLessThan(3);
    expect(ratio(token('.dark', 'line-strong'), token('.dark', 'surface'))).toBeLessThan(3);
  });

  it('tailwind exposes it as the `field` colour', () => {
    const cfg = readFileSync(join(root, 'tailwind.config.ts'), 'utf8');
    expect(cfg).toMatch(/field: token\('field-border'\)/);
  });

  it.each([
    ['app/login/page.tsx', 1],
    ['components/audit/AuditFilters.tsx', 1],
    ['components/queue/ActionDetailPanel.tsx', 1],
    ['components/detail/DestructiveConfirm.tsx', 1],
  ])('%s: its text fields use border-field, not border-line-strong', (file, n) => {
    const src = readFileSync(join(root, file), 'utf8');
    expect(src.match(/\bborder-field\b/g)?.length ?? 0).toBe(n);
    // No input, textarea or select class list keeps the low-contrast outline.
    const fieldClassLists = [...src.matchAll(/<(input|textarea|select)\b[\s\S]*?className=(["'{])([\s\S]*?)(?:\2|\})/g)].map(m => m[3]!);
    for (const cls of fieldClassLists) expect(cls).not.toMatch(/border-line-strong/);
  });
});
