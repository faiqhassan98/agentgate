/**
 * Every path that reads what the database login can write finishes, with the right
 * answer, in a process with a small heap, over junk several times that heap (once
 * parsed). See test/heap/heapHarness.ts; the 2 GiB version is npm run test:heap.
 */
import { testDatabaseUrl } from './helpers/testDb';
import { HEAP_LIMIT_MB, HeapBed, heapPaths, mutatingPaths } from './heap/heapHarness';

jest.setTimeout(600_000);

let bed: HeapBed;
beforeAll(async () => {
  bed = new HeapBed(testDatabaseUrl(), { lists: 2, audits: 1, exports: 1, replays: 2, walks: 1 });
  await bed.seed(6 * 16 * 1024 * 1024);
});
afterAll(() => bed.close());

for (const { path, check } of [...heapPaths(() => bed), ...mutatingPaths(() => bed)]) {
  it(`${path}: finishes within a ${HEAP_LIMIT_MB} MB heap`, async () => {
    const r = await bed.run(path);
    process.stdout.write(`heap ${path}: peak ${r.peakMb} MB of ${HEAP_LIMIT_MB} MB, RSS ${r.rssMb} MB, ${r.ms} ms${path === 'concurrent' ? ` ${JSON.stringify({ executedMs: r.result['executedMs'], slowestMs: r.result['slowestMs'] })}` : ''}\n`);
    expect({ code: r.code, stderr: r.code === 0 ? '' : r.stderr }).toEqual({ code: 0, stderr: '' });
    await check(r.result);
  });
}
