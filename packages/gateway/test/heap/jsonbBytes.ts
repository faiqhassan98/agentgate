/**
 * A large jsonb value in the form Postgres stores it, built here instead of by Postgres:
 * parsing 16 MiB of `{},{},...` costs the server about 2 GB for a moment (it was killed
 * in a 3 GB container); storing and reading it does not. The stored value is the same:
 * checkEncoding compares small ones, byte for byte, with what Postgres makes itself.
 *
 * The bytes go in through a cast without a function (bytea AS jsonb), which only a
 * superuser can create: withJsonbCasts makes it for the seeding and drops it again.
 */
import type { Pool } from 'pg';

const OBJECT = 0x20000000;
const ARRAY = 0x40000000;
const CONTAINER = 0x50000000;
const HAS_OFFSET = 0x80000000;
const STRIDE = 32;

const padding = (len: number): number => (4 - (len % 4)) % 4;

/** Container elements as stored: their JSON text, and the bytes Postgres keeps for them. */
const ELEMENTS = {
  '{}': Buffer.from('00000020', 'hex'),
  '{"a":0}': Buffer.from('01000020' + '01000080' + '09000010' + '61000000' + '18000000' + '0080', 'hex'),
} as const;
export type Element = keyof typeof ELEMENTS;

/** An array of `n` copies of one element. */
export function storedArray(element: Element, n: number): Buffer {
  const e = ELEMENTS[element];
  const step = Buffer.concat([Buffer.alloc(padding(e.length)), e]); // later elements carry the padding that aligns them
  const out = Buffer.alloc(4 + 4 * n + e.length + (n - 1) * step.length);
  out.writeUInt32LE((ARRAY | n) >>> 0, 0);
  for (let i = 0; i < n; i++) {
    const end = e.length + i * step.length;
    out.writeUInt32LE((i % STRIDE === 0 ? CONTAINER | HAS_OFFSET | end : CONTAINER | step.length) >>> 0, 4 + 4 * i);
  }
  e.copy(out, 4 + 4 * n);
  if (n > 1) out.fill(step, 4 + 4 * n + e.length);
  return out;
}

/** {"a": <array>, ...strings}: keys in Postgres's order (length, then bytes). */
export function storedObject(array: Buffer, strings: Record<string, string>): Buffer {
  const pairs: Array<[string, Buffer | string]> = [['a', array], ...Object.entries(strings)];
  pairs.sort((x, y) => x[0].length - y[0].length || (x[0] < y[0] ? -1 : 1));
  const head = Buffer.alloc(4 + 8 * pairs.length);
  head.writeUInt32LE((OBJECT | pairs.length) >>> 0, 0);
  const data: Buffer[] = [];
  let total = 0;
  let i = 0;
  const entry = (type: number, ...parts: Buffer[]) => {
    const len = parts.reduce((s, p) => s + p.length, 0);
    data.push(...parts);
    total += len;
    head.writeUInt32LE((i % STRIDE === 0 ? type | HAS_OFFSET | total : type | len) >>> 0, 4 + 4 * i);
    i++;
  };
  for (const [k] of pairs) entry(0, Buffer.from(k));
  for (const [, v] of pairs) {
    if (typeof v === 'string') entry(0, Buffer.from(v));
    else entry(CONTAINER, Buffer.alloc(padding(total)), v);
  }
  return Buffer.concat([head, ...data]);
}

/** Creates the casts, checks the encoding against Postgres's own, runs fn, drops the casts. */
export async function withJsonbCasts<T>(admin: Pool, fn: () => Promise<T>): Promise<T> {
  const drop = async () => {
    await admin.query('DROP CAST IF EXISTS (bytea AS jsonb)');
    await admin.query('DROP CAST IF EXISTS (jsonb AS bytea)');
  };
  await drop();
  await admin.query('CREATE CAST (bytea AS jsonb) WITHOUT FUNCTION');
  await admin.query('CREATE CAST (jsonb AS bytea) WITHOUT FUNCTION');
  try {
    const strings = { idempotency_key: 'k-1', correlation_id: 'junk' };
    for (const element of Object.keys(ELEMENTS) as Element[]) {
      for (const n of [1, 2, 31, 32, 33, 100]) {
        const list = `[${Array(n).fill(element).join(',')}]`;
        for (const [json, mine] of [
          [list, storedArray(element, n)],
          [`{"a":${list},"correlation_id":"junk","idempotency_key":"k-1"}`, storedObject(storedArray(element, n), strings)],
        ] as const) {
          const { rows } = await admin.query<{ b: Buffer }>('SELECT $1::jsonb::bytea AS b', [json]);
          if (!rows[0]!.b.equals(mine)) throw new Error(`stored form differs from Postgres's: ${n} x ${element}`);
        }
      }
    }
    return await fn();
  } finally {
    await drop();
  }
}
