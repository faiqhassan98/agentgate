import { createHmac, timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Request } from 'express';
import type { Pool } from 'pg';
import type { IdentityProvider, Identity, Role } from './identity';
import { isUnavailableError } from '../db/pool';
import { logger } from '../logger';
import { SafeMessageError } from '../logging/safeError';

const AUTH_CACHE_MAX_ENTRIES = 1_000;
const AUTH_CACHE_TTL_DEFAULT_MS = 5_000;
const AUTH_CACHE_TTL_MAX_MS = 30_000;

interface CacheEntry {
  identity: Identity;
  expiresAt: number; // performance.now() value (monotonic)
}

function loadCacheTtlMs(): number {
  const raw = (process.env['AUTH_CACHE_TTL_MS'] ?? '').trim();
  if (!raw) return AUTH_CACHE_TTL_DEFAULT_MS;
  const v = Number(raw);
  if (!Number.isInteger(v) || v < 0) return AUTH_CACHE_TTL_DEFAULT_MS;
  return Math.min(v, AUTH_CACHE_TTL_MAX_MS);
}

/** Wraps a DB unavailability so the auth middleware can distinguish it from bad credentials. */
export class DbUnavailableError extends SafeMessageError {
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
 * Auth path:
 *   1. Extract Bearer token.
 *   2. Compute HMAC(pepper, token) once — not attacker-steerable.
 *   3. Check positive auth cache (key = hmac hex, TTL = AUTH_CACHE_TTL_MS, max 1000 entries).
 *      Cache hit → return immediately (bypasses peekLimit and DB).
 *   4. peekLimit checked by authenticate() middleware before this method is called.
 *   5. Query WHERE (token_hash=$1 OR token_next_hash=$1) AND disabled_at IS NULL (index scan).
 *      >1 row → fail closed (ambiguous identity).
 *   6. timingSafeEqual on the fetched hash as defence in depth (both always evaluated).
 *   7. DB unavailable → throw DbUnavailableError (caller maps to 503).
 */
export class DbTokenIdentityProvider implements IdentityProvider {
  /** Tells authenticate() to run peekLimit before the DB lookup. */
  readonly requiresPreAuthGate = true;

  private readonly cacheTtlMs: number;
  // Map insertion order = oldest first for O(1) eviction when cap is reached.
  private readonly cache = new Map<string, CacheEntry>();

  constructor(
    private readonly pool: Pool,
    private readonly pepper: string,
    cacheTtlMs?: number,
  ) {
    this.cacheTtlMs = cacheTtlMs !== undefined ? cacheTtlMs : loadCacheTtlMs();
  }

  fromCache(req: Request): Identity | null | undefined {
    if (this.cacheTtlMs === 0) return undefined; // cache disabled
    const token = extractBearer(req);
    if (!token) return undefined;
    const key = hmacToken(this.pepper, token).toString('hex');
    const entry = this.cache.get(key);
    if (!entry) return undefined;
    if (performance.now() > entry.expiresAt) {
      this.cache.delete(key);
      return undefined;
    }
    return entry.identity;
  }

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

    if (rows.length > 1) {
      // Fail closed: ambiguous — two identities share a hash. Log without tokens.
      logger.error({
        msg: 'ambiguous token hash: multiple identities matched — failing closed',
        identity_ids: rows.map(r => r.id),
      });
      return null;
    }

    // Always evaluate both comparisons to avoid timing side-channels.
    for (const row of rows) {
      const matchCurrent = timingSafeEqual(hash, row.token_hash);
      const matchNext    = row.token_next_hash !== null && timingSafeEqual(hash, row.token_next_hash);
      if (matchCurrent || matchNext) {
        const identity: Identity = { actorId: row.id, role: row.role };
        this.putCache(hash.toString('hex'), identity);
        return identity;
      }
    }
    return null;
  }

  private putCache(key: string, identity: Identity): void {
    if (this.cacheTtlMs === 0) return;
    // Evict oldest if at capacity
    if (this.cache.size >= AUTH_CACHE_MAX_ENTRIES) {
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) this.cache.delete(oldest);
    }
    this.cache.set(key, { identity, expiresAt: performance.now() + this.cacheTtlMs });
  }
}
