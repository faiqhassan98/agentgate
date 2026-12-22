import type { Config } from 'tailwindcss';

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
        'space-grotesk': ['var(--font-space-grotesk)', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      colors: {
        // Option C — cool graphite-blue. All contrast ratios verified with WCAG 2.x formula.
        // brand-500 on zinc-50 (light focus ring): 6.22:1 AA ✓
        // white on brand-600 (primary btn):        9.17:1 AAA ✓
        // brand-300 on zinc-950 (dark focus ring):  7.40:1 AAA ✓
        // brand-800 on brand-300 (dark secondary):  5.54:1 AA ✓
        brand: {
          50:  '#eef4f8',
          300: '#7aa3be',
          400: '#5588aa',
          500: '#3a6186',
          600: '#2d4a68',
          700: '#1f3550',
          800: '#152840',
        },
        // Approve CTA green. white on accent-600: 5.34:1 AA ✓; white on accent-700: 7.82:1 AAA ✓
        accent: {
          300: '#6edcb0',
          400: '#34c88a',
          500: '#10a070',
          600: '#0d7a55',
          700: '#095e40',
        },
        success: {
          DEFAULT: '#166534',
          dark: '#4ade80',
        },
        warning: {
          DEFAULT: '#92400e',
          dark: '#fbbf24',
        },
        danger: {
          DEFAULT: '#991b1b',
          dark: '#f87171',
        },
        // Fixed from prior erroneous indigo values. #1a567a on white: 7.91:1 AAA ✓
        info: {
          DEFAULT: '#1a567a',
          dark: '#7ab8d4',
        },
        // Violet accent — CTA buttons and nav wordmark only. Dense data surfaces untouched.
        // white on violet-600 (#7c3aed):  5.70:1 AA ✓
        // white on violet-700 (#6d28d9):  7.10:1 AAA ✓
        // white on gradient midpoint:     9.05:1 AAA ✓
        // violet-600 on zinc-50 (nav wordmark light): 5.46:1 AA ✓
        // violet-400 on zinc-900 (nav wordmark dark):  6.51:1 AA ✓
        violet: {
          300: '#c4b5fd',
          400: '#a78bfa',
          500: '#8b5cf6',
          600: '#7c3aed',
          700: '#6d28d9',
          900: '#4c1d95',
        },
      },
      boxShadow: {
        card: '0 1px 3px 0 rgb(0 0 0 / 0.07), 0 1px 2px -1px rgb(0 0 0 / 0.05)',
        'card-hover': '0 4px 6px -1px rgb(0 0 0 / 0.07), 0 2px 4px -2px rgb(0 0 0 / 0.05)',
        'violet-glow': '0 0 24px 0 rgb(139 92 246 / 0.35)',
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
