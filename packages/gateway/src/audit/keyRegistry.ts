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
 */
import type { KeyRing } from '../config';
import type { Queryable } from './proof';

/** The registered ids, or null before migration 029. */
export async function registeredKeyIds(db: Queryable): Promise<string[] | null> {
  const { rows: t } = await db.query<{ ok: boolean }>(`SELECT to_regclass('public.audit_key_registry') IS NOT NULL AS ok`);
  if (!t[0]!.ok) return null;
  const { rows } = await db.query<{ key_id: string }>('SELECT key_id FROM public.audit_key_registry ORDER BY key_id');
  return rows.map(r => r.key_id);
}

/** Why a gateway with `ring` must not run against `registered`, or null. Names key ids only. */
export function registryProblem(registered: readonly string[], ring: KeyRing<string>): string | null {
  if (registered.length === 0) {
    return 'no audit key id is registered in the database: run register-audit-keys as the database owner (docs/operations.md, "Upgrading to migration 029")';
  }
  const missing = registered.filter(id => !ring.keys.has(id));
  if (missing.length > 0) {
    return `audit key ids registered in the database are missing from AUDIT_HMAC_KEYS: ${missing.join(', ')}. ` +
      'Events signed with them could not be verified (genuine runs would look like junk). Put the keys back in the ring; ' +
      'retire an id only with register-audit-keys --retire, once no retained event needs it (docs/operations.md, "Rotating the audit key")';
  }
  if (!registered.includes(ring.activeKeyId)) {
    return `AUDIT_HMAC_ACTIVE_KEY_ID ${ring.activeKeyId} is not registered in the database: run register-audit-keys as the database owner ` +
      'with this ring before making it active (docs/operations.md, "Rotating the audit key")';
  }
  return null;
}
