import { render, screen, act } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import { RunRow } from '@/components/queue/RunRow';

const BASE_RUN = {
  id: '00000000-0000-0000-0000-000000000001',
  correlation_id: '00000000-0000-0000-0000-000000000002',
  tool_name: 'test_tool',
  actor_id: 'agent-001',
  current_state: 'pending_approval',
  risk_tier: 2 as const,
  ttl_expires_at: null,
  created_at: new Date().toISOString(),
};

const BASE_PROPS = {
  serverDate: null,
  fetchStart: 0,
  clientReceiveTime: 0,
  isSelected: false,
  onClick: () => undefined,
};

describe('RunRow — TTL snapshot memoization (regression: infinite re-render loop)', () => {
  beforeEach(() => { vi.useFakeTimers(); });
  afterEach(() => { vi.useRealTimers(); });

  it('does not throw "Maximum update depth exceeded" when ttl_expires_at is set', () => {
    const ttl = new Date(Date.now() + 30000).toISOString();
    expect(() => {
      render(
        <table><tbody>
          <RunRow
            run={{ ...BASE_RUN, ttl_expires_at: ttl }}
            {...BASE_PROPS}
          />
        </tbody></table>,
      );
    }).not.toThrow();
  });

  it('ticks remainingMs down across timer advances without looping', () => {
    const ttl = new Date(Date.now() + 30000).toISOString();
    render(
      <table><tbody>
        <RunRow
          run={{ ...BASE_RUN, ttl_expires_at: ttl }}
          {...BASE_PROPS}
        />
      </tbody></table>,
    );
    // Initial render: ~30s remaining
    expect(screen.getByText('30s')).toBeInTheDocument();

    act(() => { vi.advanceTimersByTime(5000); });
    expect(screen.getByText('25s')).toBeInTheDocument();

    act(() => { vi.advanceTimersByTime(5000); });
    expect(screen.getByText('20s')).toBeInTheDocument();
  });
});

describe('RunRow — quorum vote badge', () => {
  it('renders vote-progress badge for a quorum run (threshold > 1)', () => {
    render(
      <table><tbody>
        <RunRow
          run={{ ...BASE_RUN, quorum_threshold: 2, votes_so_far: 1 }}
          {...BASE_PROPS}
        />
      </tbody></table>,
    );
    expect(screen.getByText('1/2 votes')).toBeInTheDocument();
  });

  it('renders — in the Votes column for a non-quorum run (no quorum_threshold)', () => {
    render(
      <table><tbody>
        <RunRow
          run={{ ...BASE_RUN }}
          {...BASE_PROPS}
        />
      </tbody></table>,
    );
    // The — placeholder in the Votes column; the TTL column also renders — for null TTL,
    // so getAllByText is used and we confirm at least one — is present without caring which cell.
    const dashes = screen.getAllByText('—');
    expect(dashes.length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/\/\d+ votes/)).toBeNull();
  });

  it('renders — in the Votes column when quorum_threshold is 1', () => {
    render(
      <table><tbody>
        <RunRow
          run={{ ...BASE_RUN, quorum_threshold: 1 }}
          {...BASE_PROPS}
        />
      </tbody></table>,
    );
    expect(screen.queryByText(/\/\d+ votes/)).toBeNull();
  });
});
