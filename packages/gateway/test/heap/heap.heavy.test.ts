/**
 * The heap test over 2 GiB of junk (npm run test:heap). It wipes its database and
 * writes gigabytes, so it needs a throwaway, DISK-BACKED one of its own, named by
 * HEAP_DATABASE_URL only, with the marker every destructive test asks for
 * (docs/operations.md, "Memory"). HEAP_JUNK_MIB (default 2048) and HEAP_LIMIT_MB
 * (default 384) change the amount and the limit.
 */
import { assertDisposableLoadDb, loadDatabaseUrl } from '../load/loadDb';
import { HEAP_LIMIT_MB, HeapBed, heapPaths, mutatingPaths } from './heapHarness';

jest.setTimeout(3_600_000);

const JUNK_MIB = Number(process.env['HEAP_JUNK_MIB'] ?? 2048);
let bed: HeapBed;
beforeAll(async () => {
  if (!process.env['HEAP_DATABASE_URL']) throw new Error('HEAP_DATABASE_URL is not set (the heap test never uses another database)');
  const url = loadDatabaseUrl({ ...process.env, LOAD_DATABASE_URL: process.env['HEAP_DATABASE_URL'] });
  await assertDisposableLoadDb(url);
  bed = new HeapBed(url);
  await bed.seed(JUNK_MIB * 1024 * 1024);
  process.stdout.write(`heap: ${bed.fixture.junkEvents} junk events, ${Math.round(bed.fixture.junkBytes / 1024 / 1024)} MiB of text\n`);
});
afterAll(() => bed?.close());

for (const { path, check } of [...heapPaths(() => bed), ...mutatingPaths(() => bed)]) {
  it(`${path}: finishes within a ${HEAP_LIMIT_MB} MB heap`, async () => {
    const r = await bed.run(path);
    process.stdout.write(`heap ${path}: peak ${r.peakMb} MB of ${HEAP_LIMIT_MB} MB, RSS ${r.rssMb} MB, ${r.ms} ms${path === 'concurrent' ? ` ${JSON.stringify({ executedMs: r.result['executedMs'], slowestMs: r.result['slowestMs'] })}` : ''}\n`);
    expect({ code: r.code, stderr: r.code === 0 ? '' : r.stderr }).toEqual({ code: 0, stderr: '' });
    await check(r.result);
  });
}
