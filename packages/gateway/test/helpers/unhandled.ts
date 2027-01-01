import nativeModule from 'node:module';

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

/**
 * Runs `fn` with a count of what Node reports as unhandled rejections (in the gateway they
 * end the process). Jest gives tests a copy of `process` whose listeners never hear of
 * them, so this listens on the real one, and first checks that it does hear of one. Node
 * reports only once the event loop has turned (never during fake timers): wait a moment
 * in real time before reading the count.
 */
export async function countUnhandled(fn: (reported: () => number) => Promise<void>): Promise<void> {
  const real = (nativeModule as unknown as { _load(name: string): NodeJS.Process })._load('node:process');
  let n = 0;
  const count = () => { n++; };
  real.on('unhandledRejection', count);
  try {
    // It does hear of one: a rejection handled only a moment later.
    const late = Promise.reject(new Error('handled late'));
    await sleep(50);
    late.catch(() => undefined);
    expect(n).toBe(1);
    n = 0;
    await fn(() => n);
  } finally { real.removeListener('unhandledRejection', count); }
}
