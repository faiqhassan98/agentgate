// @vitest-environment node
import { readFileSync } from 'node:fs';
import path from 'node:path';
import postcss from 'postcss';
import tailwindcss from 'tailwindcss';
import { describe, expect, it } from 'vitest';
import config from '../tailwind.config';

// The `focus-visible:` variant draws rings only outside pointer mode, except on text fields.

async function css(classes: string): Promise<string> {
  const result = await postcss([
    tailwindcss({ ...config, content: [{ raw: `<div class="${classes}"></div>`, extension: 'html' }] }),
  ]).process('@tailwind utilities;', { from: undefined });
  return result.css;
}

function selectorsFor(out: string, escapedClass: string): string[] {
  return postcss.parse(out).nodes
    .filter((n): n is postcss.Rule => n.type === 'rule' && n.selector.includes(escapedClass))
    .map((r) => r.selector);
}

describe('focus-visible variant', () => {
  it('applies in keyboard mode (attribute unset or "keyboard") and on text fields in any mode', async () => {
    const out = await css('focus-visible:ring-2 focus-visible:ring-focus focus-visible:shadow-glow');
    for (const cls of ['.focus-visible\\:ring-2', '.focus-visible\\:ring-focus', '.focus-visible\\:shadow-glow']) {
      expect(selectorsFor(out, cls)).toEqual([
        `html:not([data-input-modality="pointer"]) ${cls}:focus-visible`,
        `${cls}:focus-visible:is(input, textarea, select, [contenteditable]:not([contenteditable="false"]))`,
      ]);
    }
  });

  it('leaves non-focus utilities, such as a decorative ring-1 ring-inset, untouched', async () => {
    const out = await css('ring-1 ring-inset focus:outline-none');
    expect(selectorsFor(out, '.ring-1')).toEqual(['.ring-1']);
    expect(selectorsFor(out, '.ring-inset')).toEqual(['.ring-inset']);
    expect(selectorsFor(out, '.focus\\:outline-none')).toEqual(['.focus\\:outline-none:focus']);
  });
});

describe('browser outline in pointer mode (globals.css)', () => {
  const src = readFileSync(path.join(__dirname, '../app/globals.css'), 'utf8');

  it('is hidden only outside forced-colors mode, only while :focus-visible, and never on text fields', () => {
    const at = postcss.parse(src).nodes
      .flatMap((n) => (n.type === 'atrule' && n.name === 'layer' ? n.nodes ?? [] : [n]))
      .find((n): n is postcss.AtRule => n.type === 'atrule' && n.name === 'media' && n.params === '(forced-colors: none)');
    expect(at).toBeDefined();
    const rules = (at!.nodes ?? []).filter((n): n is postcss.Rule => n.type === 'rule');
    expect(rules.map((r) => r.selector)).toEqual([
      "html[data-input-modality='pointer'] :focus-visible:not(input, textarea, select, [contenteditable]:not([contenteditable='false']))",
    ]);
    expect(rules[0]!.nodes.map((d) => d.toString())).toEqual(['outline: none']);
  });

  it('no other rule in the stylesheet mentions the modality', () => {
    expect(src.match(/data-input-modality/g)).toHaveLength(1);
  });
});
