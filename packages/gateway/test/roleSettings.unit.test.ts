import { timeoutMs } from '../src/db/roleSettings';

describe('timeoutMs: a stored timeout value in ms', () => {
  it.each([
    ['5s', 5_000], ['3000', 3_000], ['1min', 60_000], ['100ms', 100], ['1h', 3_600_000], ['1d', 86_400_000],
    ['0', 0], [' 5s ', 5_000], ['1500us', 1.5],
  ])('%s → %s', (v, ms) => { expect(timeoutMs(v)).toBe(ms); });

  it.each([['1.5s'], ['-1'], ['5 sec'], [''], ['s'], ['5s5'], ['1'.repeat(13)], [' '.repeat(50)], ['5x']])(
    '%j is not read (set back to the default)', v => { expect(timeoutMs(v)).toBeNull(); });
});
