import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Request } from 'express';
import type { Pool } from 'pg';
import type { IdentityProvider, Identity, Role } from './identity';
import { isUnavailableError } from '../db/pool';

/** Wraps a DB unavailability so the auth middleware can distinguish it from bad credentials. */
export class DbUnavailableError extends Error {
  readonly cause: unknown;
  constructor(cause: unknown) {
    super('identity DB unavailable');
    this.name = 'DbUnavailableError';
    this.cause = cause;
  }
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7);
  return token.length > 0 ? token : null;
}

function hmacToken(pepper: string, token: string): Buffer {
  return createHmac('sha256', pepper).update(token).digest();
}

interface IdentityRow {
  id: string;
  role: Role;
  token_hash: Buffer;
  token_next_hash: Buffer | null;
}

/**
 * Token-based identity provider backed by the identities table.
 *
 * Auth path (per amendment 4):
 *   1. Extract Bearer token.
 *   2. Compute HMAC(pepper, token) once — not attacker-steerable.
 *   3. Query WHERE (token_hash=$1 OR token_next_hash=$1) AND disabled_at IS NULL (index scan).
 *   4. timingSafeEqual on the fetched hash as defence in depth (both always evaluated).
 *   5. DB unavailable → throw DbUnavailableError (caller maps to 503).
 */
export class DbTokenIdentityProvider implements IdentityProvider {
  /** Tells authenticate() to run peekLimit before the DB lookup. */
  readonly requiresPreAuthGate = true;

  constructor(
    private readonly pool: Pool,
    private readonly pepper: string,
  ) {}

  async identify(req: Request): Promise<Identity | null> {
    const token = extractBearer(req);
    if (!token) return null;

    const hash = hmacToken(this.pepper, token);

    let rows: IdentityRow[];
    try {
      const result = await this.pool.query<IdentityRow>(
        `SELECT id, role, token_hash, token_next_hash
           FROM identities
          WHERE (token_hash = $1 OR token_next_hash = $1)
            AND disabled_at IS NULL
          LIMIT 2`,
        [hash],
      );
      rows = result.rows;
    } catch (err) {
      if (isUnavailableError(err)) throw new DbUnavailableError(err);
      throw err;
    }

    if (rows.length === 0) return null;

    // Always evaluate both comparisons to avoid timing side-channels.
    for (const row of rows) {
      const matchCurrent = timingSafeEqual(hash, row.token_hash);
      const matchNext    = row.token_next_hash !== null && timingSafeEqual(hash, row.token_next_hash);
      if (matchCurrent || matchNext) {
        return { actorId: row.id, role: row.role };
      }
    }
    return null;
  }
}
