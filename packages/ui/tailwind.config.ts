import type { Config } from 'tailwindcss';
import plugin from 'tailwindcss/plugin';

// Every colour comes from a CSS variable in app/globals.css, so both themes
// share one set of class names (no dark: colour pairs).
const token = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

const config: Config = {
  darkMode: 'class',
  content: [
    './app/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    './lib/**/*.{ts,tsx}',
  ],
  theme: {
    extend: {
      borderRadius: {
        sm: '6px',
        DEFAULT: '8px',
        md: '8px',
        lg: '12px',
      },
      fontFamily: {
        sans: ['var(--font-inter)', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['var(--font-jetbrains-mono)', 'ui-monospace', 'monospace'],
        display: ['var(--font-display)', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      colors: {
        canvas: token('canvas'),
        surface: { DEFAULT: token('surface'), 2: token('surface-2') },
        sidebar: token('sidebar'),
        line: { DEFAULT: token('line'), strong: token('line-strong') },
        fg: { DEFAULT: token('fg'), muted: token('fg-muted'), subtle: token('fg-subtle') },
        brand: { violet: token('brand-violet'), magenta: token('brand-magenta') },
        'on-brand': token('on-brand'),
        'primary-from': token('primary-from'),
        'primary-to': token('primary-to'),
        success: token('success'),
        warning: token('warning'),
        danger: token('danger'),
        'on-danger': token('on-danger'),
        focus: token('focus'),
        // Outline of text inputs, selects and textareas: 3:1 against what's behind them.
        field: token('field-border'),
      },
      borderColor: {
        DEFAULT: token('line'),
      },
      boxShadow: {
        // Brand glow: primary actions only.
        glow: '0 0 24px 0 rgb(var(--brand-magenta) / 0.35)',
        panel: '-24px 0 60px rgb(0 0 0 / 0.35)',
      },
      transitionDuration: {
        '150': '150ms',
        '200': '200ms',
        '250': '250ms',
      },
    },
  },
  plugins: [
    // `live:` = usable right now: not disabled and not aria-disabled (a button
    // whose request is in flight stays focusable but mustn't look active).
    plugin(({ addVariant }) => { addVariant('live', '&:enabled:not([aria-disabled="true"])'); }),
    // `focus-visible:` styles (the focus ring, the primary button's focus glow) apply
    // only while the user is on the keyboard. After a mouse, touch or pen press,
    // lib/inputModality.ts sets <html data-input-modality="pointer">, and a later
    // letter or shortcut key no longer brings the ring back on the element that was
    // clicked. Text fields (input, textarea, select, contenteditable) keep their focus
    // styles in both modes. Only these `focus-visible:` rules change, so an element's
    // own decorative ring (e.g. ring-1 ring-inset) stays as it is. Forced-colors mode
    // draws no box-shadow; its visible focus indicator is the outline that
    // `focus:outline-none` leaves (2px transparent, shown in system colours).
    plugin(({ addVariant }) => {
      addVariant('focus-visible', [
        'html:not([data-input-modality="pointer"]) &:focus-visible',
        '&:focus-visible:is(input, textarea, select, [contenteditable]:not([contenteditable="false"]))',
      ]);
    }),
  ],
};

export default config;
