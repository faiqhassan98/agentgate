import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, waitFor, within } from '@testing-library/react';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import { renderToStaticMarkup } from 'react-dom/server';
import { SystemStatusStrip } from '@/components/layout/SystemStatusStrip';
import { RunRow, type QueueRun } from '@/components/queue/RunRow';
import { breakerSummary, type CircuitBreaker } from '@/lib/system';
import { SafeText } from '@/components/ui/SafeText';

// Sidebar circuit-breaker wording (shared with the System page) and the
// queue row's wrap-don't-truncate layout.

const NOW = Date.now();
const iso = (ms: number) => new Date(NOW + ms).toISOString();
const breaker = (over: Partial<CircuitBreaker>): CircuitBreaker => ({
  tool_name: 't', error_count: 0, last_error_at: null, tripped: false, tripped_at: null, reset_at: null, ...over,
});

const BREAKERS = [
  breaker({ tool_name: 'create_pull_request', tripped: true, error_count: 5, tripped_at: iso(-60_000), reset_at: iso(600_000) }),
  breaker({ tool_name: 'create_issue', error_count: 2, last_error_at: iso(-60_000) }),
  breaker({ tool_name: 'merge_pull_request', tripped: true, error_count: 7, reset_at: iso(-60_000) }),
  breaker({ tool_name: 'list_issues' }),
];

let breakers: CircuitBreaker[];
beforeEach(() => {
  breakers = BREAKERS;
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ circuit_breakers: breakers }), { status: 200 })));
});
afterEach(() => vi.unstubAllGlobals());

function renderStrip(variant: 'sidebar' | 'rail' | 'bar') {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <SystemStatusStrip variant={variant} />
    </SWRConfig>,
  );
}
const chip = (tool: string) => document.querySelector(`[data-breaker-chip="${tool}"]`) as HTMLElement;

describe('sidebar circuit breakers', () => {
  it.each(['sidebar', 'bar'] as const)('%s: same wording as the System page, never "ok"', async (variant) => {
    renderStrip(variant);
    await waitFor(() => expect(chip('create_issue')).not.toBeNull());
    expect(chip('create_pull_request')).toHaveTextContent('· Tripped');
    expect(chip('create_issue')).toHaveTextContent('· 2 errors recorded');
    expect(chip('merge_pull_request')).toHaveTextContent('· Reset time passed');
    expect(chip('list_issues')).toHaveTextContent('· No errors recorded');
    expect(document.body.textContent).not.toMatch(/\bok\b|healthy/i);
  });

  it('tone follows the verdict: tripped danger, reset passed warning, errors neutral; never success', async () => {
    renderStrip('sidebar');
    await waitFor(() => expect(chip('create_issue')).not.toBeNull());
    expect(chip('create_pull_request').className).toContain('text-danger');
    expect(chip('merge_pull_request').className).toContain('text-warning');
    expect(chip('create_issue').className).toContain('text-fg-muted');
    for (const b of BREAKERS) expect(chip(b.tool_name).className).not.toContain('success');
  });

  it('the tooltip carries the verdict detail', async () => {
    renderStrip('sidebar');
    await waitFor(() => expect(chip('merge_pull_request')).not.toBeNull());
    const tip = document.getElementById(chip('merge_pull_request').getAttribute('aria-describedby')!)!;
    expect(tip).toHaveTextContent('calls are let through');
  });

  it('tool names wrap instead of truncating', async () => {
    renderStrip('sidebar');
    await waitFor(() => expect(chip('create_pull_request')).not.toBeNull());
    expect(chip('create_pull_request').querySelector('.truncate')).toBeNull();
    expect(chip('create_pull_request').querySelectorAll('wbr').length).toBeGreaterThan(0);
  });

  it('rail: counts with the same rule, and never says "ok"', async () => {
    renderStrip('rail');
    await waitFor(() => expect(document.querySelector('[data-breaker-rail]')).not.toBeNull());
    const rail = document.querySelector('[data-breaker-rail]') as HTMLElement;
    expect(rail).toHaveAttribute('title', '1 circuit breaker tripped');
    expect(rail).toHaveAttribute('data-breaker-rail', 'danger');
    expect(rail.textContent).not.toMatch(/\bok\b/i);
  });

  it('rail with only errors recorded is neutral, not ok', async () => {
    breakers = [breaker({ tool_name: 'a', error_count: 3 }), breaker({ tool_name: 'b' })];
    renderStrip('rail');
    await waitFor(() => expect(document.querySelector('[data-breaker-rail]')).not.toBeNull());
    const rail = document.querySelector('[data-breaker-rail]') as HTMLElement;
    expect(rail).toHaveAttribute('title', 'No circuit breakers tripped');
    expect(rail).toHaveAttribute('data-breaker-rail', 'neutral');
    expect(rail.textContent).not.toMatch(/\bok\b|healthy/i);
  });

  it('breakerSummary: an ignored trip is a warning, counted apart from tripped ones', () => {
    const ignored = breaker({ trip_ignored: true, reset_at: iso(23 * 3600_000) });
    expect(breakerSummary([ignored, breaker({ error_count: 4 })], NOW))
      .toMatchObject({ tone: 'warning', short: ['1', 'ignored'], label: '1 circuit breaker marked tripped, ignored by the gateway' });
    expect(breakerSummary([breaker({ tripped: true }), ignored], NOW)).toMatchObject({ tone: 'danger', short: ['1', 'tripped'] });
  });

  it('breakerSummary: tripped beats reset-passed beats none', () => {
    const tripped = breaker({ tripped: true });
    const passed = breaker({ tripped: true, reset_at: iso(-1000) });
    const errs = breaker({ error_count: 4 });
    expect(breakerSummary([tripped, passed, errs], NOW)).toMatchObject({ tone: 'danger', short: ['1', 'tripped'] });
    expect(breakerSummary([passed, passed, errs], NOW)).toMatchObject({ tone: 'warning', short: ['2', 'reset'], label: '2 circuit breakers still marked tripped, reset time passed' });
    expect(breakerSummary([errs], NOW)).toMatchObject({ tone: 'neutral', short: ['0', 'tripped'] });
    for (const set of [[tripped], [passed], [errs], []]) expect(JSON.stringify(breakerSummary(set, NOW))).not.toMatch(/\bok\b|healthy/i);
  });
});

describe('SafeText breakAfter (soft breaks)', () => {
  // Plain ASCII renders exactly as the old softBreaks did, with no wrapper.
  const html = (text: string, after?: string) => renderToStaticMarkup(<SafeText text={text} breakAfter={after} />);
  it('keeps the text and adds a break opportunity after each joint', () => {
    expect(html('acme-corp/widgets/sub', '/')).toBe('acme-corp/<wbr/>widgets/<wbr/>sub');
    expect(html('create_pull_request', '_')).toBe('create_<wbr/>pull_<wbr/>request');
    expect(html('plain', '/')).toBe('plain');
    expect(html('a//b/', '/')).toBe('a/<wbr/>/<wbr/>b/<wbr/>');
    expect(html('', '/')).toBe('');
    expect(html('a/b')).toBe('a/b');
    // Non-ASCII text is isolated; the breaks still apply inside it.
    expect(html('café/menü', '/')).toBe('<bdi data-untrusted="">café/<wbr/>menü</bdi>');
  });
});

describe('queue row: wraps, never truncates', () => {
  const run: QueueRun = {
    id: 'r1', correlation_id: '00000000-0000-4000-8000-000000000001', tool_name: 'create_pull_request_with_a_long_name',
    actor_id: 'release-automation-bot-for-the-platform-team', current_state: 'pending_approval', risk_tier: 2,
    ttl_expires_at: iso(300_000), created_at: iso(-60_000), target: 'a-very-long-organisation-name/an-equally-long-repository-name',
  };

  function renderRow() {
    return render(
      <table data-queue-table><tbody>
        <RunRow run={run} actionClass="write" serverDate={null} fetchStart={NOW} clientReceiveTime={NOW} isSelected={false} onClick={() => {}} />
      </tbody></table>,
    );
  }

  it('shows the full tool, agent and target with break opportunities and no ellipsis', () => {
    renderRow();
    const row = screen.getByRole('row');
    const open = within(row).getByRole('button', { name: `Open ${run.tool_name} requested by ${run.actor_id}` });
    expect(open).toHaveTextContent(run.tool_name);
    expect(open.querySelectorAll('wbr').length).toBe(6);
    const target = row.querySelector('[data-target]') as HTMLElement;
    expect(target).toHaveTextContent(run.target!);
    expect(target.querySelectorAll('wbr').length).toBe(1);
    expect(row).toHaveTextContent(run.actor_id);
    expect(row.querySelector('.truncate, [class*="max-w-"]')).toBeNull();
    for (const el of [open, target, within(row).getByText(run.actor_id)]) expect(el.className).toContain('[overflow-wrap:anywhere]');
  });
});

describe('M5: Queue Tool and Agent columns get set shares from lg up', () => {
  it('the Tool and Agent headings carry widths, so Target can’t take all the spare room', () => {
    const src = readFileSync(join(__dirname, '../components/queue/RunsTable.tsx'), 'utf8');
    expect(src).toMatch(/<TH className="lg:w-\[28%\]" data-col="tool">Tool<\/TH>/);
    expect(src).toMatch(/<TH className="lg:w-\[16%\]" data-col="agent">Agent<\/TH>/);
  });
});
