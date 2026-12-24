import type { Config } from 'tailwindcss';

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
  plugins: [],
};

export default config;
