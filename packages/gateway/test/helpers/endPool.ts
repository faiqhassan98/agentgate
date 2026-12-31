import type { Pool } from 'pg';

/** Ends the pool, waiting at most `ms`; the deadline's timer is cleared, so it never keeps Jest alive. */
export async function endPool(pool: Pool, ms = 10_000): Promise<void> {
  let deadline: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([pool.end(), new Promise<void>(resolve => { deadline = setTimeout(resolve, ms); })]);
  } finally {
    clearTimeout(deadline);
  }
}
