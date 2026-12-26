import { beforeEach } from 'vitest';
import { findLoadedRun, loadedRuns, publishLoadedRuns, resetLoadedRuns, searchLoadedRuns, type LoadedRun } from '@/lib/loadedRuns';

const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const row = (source: LoadedRun['source'], n: number, current_state: string): LoadedRun => ({
  source, correlation_id: id(n), tool_name: 'close_issue', actor_id: `agent-${n}`, target: 'acme/widgets', current_state,
});

beforeEach(() => resetLoadedRuns());

describe('loaded runs: no stale Queue state', () => {
  it('the same run in Queue and History: History wins in search, lookup and the list, whatever the order of publishing', () => {
    for (const order of [['queue', 'history'], ['history', 'queue']] as const) {
      resetLoadedRuns();
      for (const src of order) publishLoadedRuns(src, [row(src, 1, src === 'queue' ? 'pending_approval' : 'rejected')]);
      expect(searchLoadedRuns('close')).toEqual([row('history', 1, 'rejected')]);
      expect(findLoadedRun(id(1))).toEqual(row('history', 1, 'rejected'));
      expect(loadedRuns()).toHaveLength(1);
    }
  });

  it('runs only in Queue still show, queue first', () => {
    publishLoadedRuns('queue', [row('queue', 2, 'pending_approval'), row('queue', 1, 'pending_approval')]);
    publishLoadedRuns('history', [row('history', 1, 'executed'), row('history', 3, 'expired')]);
    expect(searchLoadedRuns('agent').map(r => [r.source, r.correlation_id])).toEqual([
      ['queue', id(2)], ['history', id(1)], ['history', id(3)],
    ]);
  });

  it('publishing [] (Queue unmounted) removes every Queue entry', () => {
    publishLoadedRuns('queue', [row('queue', 1, 'pending_approval')]);
    publishLoadedRuns('queue', []);
    expect(searchLoadedRuns('close')).toEqual([]);
    expect(findLoadedRun(id(1))).toBeNull();
  });
});
