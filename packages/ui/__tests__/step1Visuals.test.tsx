import { render, screen } from '@testing-library/react';
import { vi } from 'vitest';

vi.mock('next/navigation', () => ({
  usePathname: () => '/login',
  useRouter: () => ({ push: vi.fn() }),
}));

import { auditSeverity } from '@/lib/auditSeverity';
import { BrandLoader } from '@/components/brand/BrandLoader';
import { Button } from '@/components/ui/Button';
import LoginPage from '@/app/login/page';

describe('audit event colours', () => {
  it.each(['escalated', 'outcome_unknown', 'approval_hash_mismatch', 'idempotency_mismatch', 'idempotency_mismatch_capped'])(
    '%s is amber', (t) => expect(auditSeverity(t)).toBe('warning'));
  it.each(['rejected', 'blocked', 'failed'])('%s is red', (t) => expect(auditSeverity(t)).toBe('danger'));
  it.each(['approved', 'executed'])('%s is green', (t) => expect(auditSeverity(t)).toBe('success'));
  it.each(['requested', 'executing', 'expired', 'detail_viewed', 'evidence_exported', 'quorum_vote', 'receipt_write_failed', 'something_new'])(
    '%s is neutral', (t) => expect(auditSeverity(t)).toBe('neutral'));
});

describe('BrandLoader', () => {
  it('shows the GIF on #0e0e10 and only the wordmark under reduced motion', () => {
    render(<BrandLoader visible />);
    const root = document.querySelector<HTMLElement>('[data-brand-loader="visible"]')!;
    expect(root.style.background).toMatch(/#0e0e10|rgb\(14, 14, 16\)/);
    const gif = root.querySelector('img')!;
    expect(gif.getAttribute('src')).toBe('/pactra-loader.gif');
    expect(gif.className).toMatch(/\bmotion-reduce:hidden\b/);
    const word = screen.getByText('PACTRA');
    expect(word.className).toMatch(/\bhidden\b/);
    expect(word.className).toMatch(/\bmotion-reduce:inline\b/);
    // No SVG rings left.
    expect(root.querySelector('svg')).toBeNull();
  });
});

describe('primary Button', () => {
  it('uses white text and the primary gradient tokens, not on-brand', () => {
    render(<Button variant="primary">Sign in</Button>);
    const b = screen.getByRole('button', { name: 'Sign in' });
    expect(b.className).toMatch(/\btext-white\b/);
    expect(b.className).toMatch(/\bfrom-primary-from\b/);
    expect(b.className).toMatch(/\bto-primary-to\b/);
    expect(b.className).not.toMatch(/text-on-brand/);
  });
});

describe('login headline', () => {
  it('is two lines that never wrap', () => {
    render(<LoginPage />);
    const h1 = screen.getByRole('heading', { level: 1 });
    const lines = [...h1.children].map(el => ({ text: el.textContent, cls: el.className }));
    expect(lines.map(l => l.text)).toEqual(['Every action your agents take,', 'verified before it runs.']);
    for (const l of lines) {
      expect(l.cls).toMatch(/\bblock\b/);
      expect(l.cls).toMatch(/\bwhitespace-nowrap\b/);
    }
  });
});
