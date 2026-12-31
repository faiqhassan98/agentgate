/** orderedScan (src/db/orderedScan.ts): the planner settings hold for its one query, and nothing of them stays behind. */
import { Pool } from 'pg';
import { orderedScan } from '../src/db/orderedScan';
import { testDatabaseUrl } from './helpers/testDb';

const NAMES = ['enable_seqscan', 'enable_bitmapscan', 'enable_sort', 'jit'];
const SETTINGS = `SELECT ${NAMES.map(n => `current_setting('${n}') AS ${n}`).join(', ')}, $1::int AS n`;
const all = (v: string) => Object.fromEntries(NAMES.map(n => [n, v]));

let pool: Pool; // one connection, so every query below shares it
let before: Record<string, unknown>;
beforeAll(async () => {
  pool = new Pool({ connectionString: testDatabaseUrl(), max: 1 });
  before = (await pool.query(SETTINGS, [0])).rows[0] as Record<string, unknown>;
  expect(before).toMatchObject({ enable_seqscan: 'on', enable_bitmapscan: 'on', enable_sort: 'on' });
});
afterAll(() => pool.end());

const now = async (db: { query: Pool['query'] } = pool) => (await db.query(SETTINGS, [0])).rows[0] as unknown;

it('on a pool: off for the query, back afterwards on the same connection', async () => {
  expect((await orderedScan(pool, SETTINGS, [7])).rows).toEqual([{ ...all('off'), n: 7 }]);
  expect(await now()).toEqual(before);
});

it('on a pool, after an error: the error is passed on and the next query sees the usual settings', async () => {
  await expect(orderedScan(pool, 'SELECT 1 / $1::int', [0])).rejects.toMatchObject({ code: '22012' });
  expect(await now()).toEqual(before);
});

it('on a client inside a transaction: off for the query, back for the rest of it, and the transaction goes on', async () => {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('CREATE TEMP TABLE ordered_scan_t (n int) ON COMMIT DROP');
    await c.query('INSERT INTO ordered_scan_t VALUES (1)');
    expect((await orderedScan(c, SETTINGS, [1])).rows).toEqual([{ ...all('off'), n: 1 }]);
    expect((await orderedScan(c, SETTINGS, [2])).rows).toEqual([{ ...all('off'), n: 2 }]);
    expect(await now(c)).toEqual(before);
    expect((await c.query('SELECT n FROM ordered_scan_t')).rows).toEqual([{ n: 1 }]); // written before: kept
    await c.query('COMMIT');
  } finally { c.release(); }
});

it('on a client outside a transaction it is refused (the settings would not apply)', async () => {
  const c = await pool.connect();
  try {
    await expect(orderedScan(c, SETTINGS, [1])).rejects.toMatchObject({ code: '25P01' });
    expect(await now(c)).toEqual(before);
  } finally { c.release(); }
});
