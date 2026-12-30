/**
 * The audit key id registry (migration 029): the ids of the audit keys that
 * signed genuine events. Only the database owner can write it.
 *
 * A gateway refuses to start if a registered id is missing from its ring (a
 * key removed by mistake would make that key's genuine runs look like junk:
 * a second run for an idempotency key, a run recover-runs would remove), or if
 * its active id isn't registered (events it writes must be under a registered
 * id). "Unknown key id" therefore means "never registered": an event under one
 * was not written by a gateway and protects nothing.
 *
 * Retiring an id (register-audit-keys --retire) keeps it, marked retired
 * (migration 030): the gateway no longer needs it in its ring, and events
 * under it can't be checked any more. recover-runs refuses to remove a run
 * whose proposed event names a retired id unless told to; the idempotency
 * lookup refuses a request whose earlier event names one (409), rather than
 * risk a second run.
 */
import type { KeyRing } from '../config';
import type { Queryable } from './proof';

/** The registry: ids in use, and ids retired (kept, marked, since migration 030). */
export interface KeyRegistry { active: string[]; retired: string[] }

/** The registry, null before migration 029, or 'pre030' before migration 030. */
export async function readKeyRegistry(db: Queryable): Promise<KeyRegistry | null | 'pre030'> {
  const { rows: t } = await db.query<{ ok: boolean; v030: boolean }>(
    `SELECT to_regclass('public.audit_key_registry') IS NOT NULL AS ok,
            EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass('public.audit_key_registry') AND attname = 'retired_at' AND NOT attisdropped) AS v030`);
  if (!t[0]!.ok) return null;
  if (t[0]!.v030 !== true) return 'pre030';
  const { rows } = await db.query<{ key_id: string; retired: boolean }>(
    'SELECT key_id, retired_at IS NOT NULL AS retired FROM public.audit_key_registry ORDER BY key_id');
  return { active: rows.filter(r => !r.retired).map(r => r.key_id), retired: rows.filter(r => r.retired).map(r => r.key_id) };
}

/**
 * Why a gateway with `ring` must not run against `registry`, or null. Names key ids only.
 * Every id in use must be in the ring, and the ring's active id must be in use
 * (registered, not retired). Retired ids may stay in the ring or leave it.
 */
export function registryProblem(registry: KeyRegistry, ring: KeyRing<string>): string | null {
  const registered = registry.active;
  if (registered.length === 0) {
    return 'no audit key id is registered in the database: run register-audit-keys as the database owner (docs/operations.md, "Upgrading to migration 029")';
  }
  const missing = registered.filter(id => !ring.keys.has(id));
  if (missing.length > 0) {
    return `audit key ids registered in the database are missing from AUDIT_HMAC_KEYS: ${missing.join(', ')}. ` +
      'Events signed with them could not be verified (genuine runs would look like junk). Put the keys back in the ring; ' +
      'retire an id only with register-audit-keys --retire, once no retained event needs it (docs/operations.md, "Rotating the audit key")';
  }
  if (registry.retired.includes(ring.activeKeyId)) {
    return `AUDIT_HMAC_ACTIVE_KEY_ID ${ring.activeKeyId} is retired in the database: make a key in use active ` +
      '(docs/operations.md, "Rotating the audit key")';
  }
  if (!registered.includes(ring.activeKeyId)) {
    return `AUDIT_HMAC_ACTIVE_KEY_ID ${ring.activeKeyId} is not registered in the database: run register-audit-keys as the database owner ` +
      'with this ring before making it active (docs/operations.md, "Rotating the audit key")';
  }
  return null;
}
