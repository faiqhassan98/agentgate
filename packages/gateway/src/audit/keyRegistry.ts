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
 *
 * Each registered id has a check value (migration 031): an HMAC of a fixed
 * text and the id under the key. A ring holding a registered id must hold the
 * value that gives it: the right id with another value would make every
 * genuine event under it fail (its runs would look like junk). register-audit-keys
 * sets it, only once the earliest event under the id verifies with the ring's
 * value (or there is none).
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { KeyRing } from '../config';
import type { Queryable } from './proof';
import { schemaProblem } from '../db/sizeLimits';

/** The registry: ids in use, ids retired (kept, marked, since migration 030), and their check values (031). */
export interface KeyRegistry { active: string[]; retired: string[]; checkValues: Record<string, string | null> }

/** The fixed text the check value is an HMAC of (followed by the key id). */
export const KEY_CHECK_LABEL = 'pactra-audit-key-check-v1\n';

/** The check value of `key` for `keyId` (lowercase hex). Never the key. */
export function keyCheckValue(key: string, keyId: string): string {
  return createHmac('sha256', key).update(KEY_CHECK_LABEL + keyId).digest('hex');
}

/** The registry, null before migration 029, or 'pre030' / 'pre031' before those migrations. */
export async function readKeyRegistry(db: Queryable): Promise<KeyRegistry | null | 'pre030' | 'pre031'> {
  const { rows: t } = await db.query<{ ok: boolean; v030: boolean; v031: boolean }>(
    `SELECT to_regclass('public.audit_key_registry') IS NOT NULL AS ok,
            EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass('public.audit_key_registry') AND attname = 'retired_at' AND NOT attisdropped) AS v030,
            EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass('public.audit_key_registry') AND attname = 'check_value' AND NOT attisdropped) AS v031`);
  if (!t[0]!.ok) return null;
  if (t[0]!.v030 !== true) return 'pre030';
  if (t[0]!.v031 !== true) return 'pre031';
  const { rows } = await db.query<{ key_id: string; retired: boolean; check_value: string | null }>(
    'SELECT key_id, retired_at IS NOT NULL AS retired, check_value FROM public.audit_key_registry ORDER BY key_id');
  return {
    active: rows.filter(r => !r.retired).map(r => r.key_id),
    retired: rows.filter(r => r.retired).map(r => r.key_id),
    checkValues: Object.fromEntries(rows.map(r => [r.key_id, r.check_value])),
  };
}

const sameHex = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

/**
 * Why `ring` must not be used against `registry`, or null: a registered id in
 * the ring (in use or retired) with no check value, or whose value in the ring
 * gives another one. Ids that aren't registered are trusted by nothing (an
 * event under one is junk), so they aren't checked here. Names key ids only.
 */
export function keyCheckProblem(registry: KeyRegistry, ring: KeyRing<string>): string | null {
  const ids = [...ring.keys.keys()].filter(id => id in registry.checkValues).sort();
  const missing = ids.filter(id => registry.checkValues[id] === null);
  if (missing.length > 0) {
    return `audit key ids ${missing.join(', ')} have no check value in the database (migration 031): run ` +
      'register-audit-keys as the database owner with this ring (npm run register-audit-keys), which sets it once the earliest ' +
      'event under each id verifies (docs/operations.md, "Upgrading to migration 031")';
  }
  const wrong = ids.filter(id => !sameHex(registry.checkValues[id]!, keyCheckValue(ring.keys.get(id)!, id)));
  if (wrong.length > 0) {
    return `the value of audit key ${wrong.join(', ')} in AUDIT_HMAC_KEYS doesn't match its check value in the database: ` +
      'this ring holds a wrong key value for a registered id, so genuine events under it could not be verified. Use the key ' +
      'that signed them (docs/operations.md, "Audit key check values")';
  }
  return null;
}

/**
 * For the CLIs that use the ring: why they must not run, or null. Before
 * migration 029 there is nothing to check against; between 029 and 031 the
 * check values don't exist yet.
 */
export async function ringProblem(db: Queryable, ring: KeyRing<string>): Promise<string | null> {
  // Before 032 nothing these CLIs read can be loaded (every event read selects byte_size).
  const schema = await schemaProblem(db);
  if (schema !== null) return schema;
  const registry = await readKeyRegistry(db);
  if (registry === null) return null;
  if (registry === 'pre030' || registry === 'pre031') return 'database schema is out of date: apply migration 031 (npm run migrate)';
  return keyCheckProblem(registry, ring);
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
  return keyCheckProblem(registry, ring);
}
