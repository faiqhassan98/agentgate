import { render, screen } from '@testing-library/react';
import { RunRow } from '@/components/queue/RunRow';
import { NewRowsButton } from '@/components/ui/NewRowsButton';

// Layout guards for held rows (measured in a real browser; jsdom can only
// check the structure that keeps the sizes fixed).

const RUN = {
  id: '00000000-0000-4000-8000-000000000001', correlation_id: 'c-1', tool_name: 'create_issue', actor_id: 'agent-001',
  current_state: 'pending_approval', risk_tier: 2 as const, ttl_expires_at: new Date(Date.now() + 60_000).toISOString(),
  created_at: new Date().toISOString(),
};
const PROPS = { serverDate: null, fetchStart: 0, clientReceiveTime: 0, isSelected: false, onClick: () => undefined };

function timeLeftBox(departed: boolean, ttl: string | null = RUN.ttl_expires_at) {
  const { container, unmount } = render(<table><tbody><RunRow run={{ ...RUN, ttl_expires_at: ttl }} {...PROPS} departed={departed} /></tbody></table>);
  const box = container.querySelector('td[data-label="Time left"] > [data-time-left]');
  const out = { cls: box?.getAttribute('class'), children: box?.children.length, departedLabel: !!box?.querySelector('[data-departed-label]') };
  unmount();
  return out;
}

describe('Queue: a departed row is exactly as tall as the others', () => {
  it('the ring, the "No longer pending" label and "—" all sit in the same fixed-height box', () => {
    const ring = timeLeftBox(false);
    const departed = timeLeftBox(true);
    const none = timeLeftBox(false, null);
    expect(ring.cls).toContain('md:h-[23px]');
    expect(ring.cls).toContain('md:flex');
    expect(departed.cls).toBe(ring.cls);
    expect(none.cls).toBe(ring.cls);
    expect(departed.departedLabel).toBe(true);
    expect([ring.children, departed.children, none.children]).toEqual([1, 1, 1]);
  });
});

describe('NewRowsButton: a fixed slot that never overlays the table', () => {
  it('is in the layout flow at the same size whether or not there is anything to show', () => {
    const { container, rerender } = render(<NewRowsButton count={0} noun={['decision', 'decisions']} onShow={() => {}} />);
    const slot = () => container.querySelector('[data-new-rows]')!;
    const empty = slot().getAttribute('class');
    expect(empty).not.toMatch(/\babsolute\b|\bfixed\b|sr-only/);
    expect(empty).toContain('h-8');
    expect(empty).toContain('w-56');
    expect(slot()).toHaveAttribute('role', 'status');
    rerender(<NewRowsButton count={3} noun={['decision', 'decisions']} onShow={() => {}} />);
    expect(slot().getAttribute('class')).toBe(empty);
    expect(screen.getByRole('button', { name: 'Show 3 new decisions' })).toBeInTheDocument();
  });
});
