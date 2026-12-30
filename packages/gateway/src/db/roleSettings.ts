/**
 * Session defaults stored on the gateway's own login (ALTER ROLE <login> SET ...).
 *
 * Any PostgreSQL role can set and reset its own session defaults, and they
 * outlive a password rotation and the end of every session. With only the
 * gateway's login an attacker could therefore stop the gateway for good:
 * default_transaction_read_only = on, a search_path naming no schema,
 * role = gateway_role (which lacks the receipt grant), statement_timeout = 0
 * (the gateway refuses to start) or 1 ms (every query is cancelled).
 *
 * The recovery is the owner-run rotate-app-login command, which resets them
 * for every database. As a second line, the gateway puts its login's settings
 * right at startup, before its pool opens (best effort: see
 * CLEANUP_SESSION_OPTIONS):
 *  - every per-database setting, and every setting other than the two timeouts
 *    migration 007 sets, is removed;
 *  - statement_timeout / lock_timeout outside TIMEOUT_BOUNDS_MS (or missing, or
 *    unreadable) are set back to migration 007's values.
 * Each change is logged as a security alert (names only; values could be
 * anything). The connection that did this keeps the old values: open a new one.
 */
import type { ClientBase } from 'pg';

/**
 * Startup options for the connection that runs normaliseRoleSettings. They
 * outrank the login's stored defaults (client options take precedence over
 * ALTER ROLE ... SET), so a stored 1 ms timeout, read-only default, empty
 * search_path, other role, library to preload (every login fails), idle-session
 * timeout (the session ends while idle) or exit_on_error can't stop the
 * clean-up itself.
 *
 * Best effort: it covers only the parameters named here. A stored default this
 * list doesn't override and that stops a session (on PostgreSQL 17+,
 * transaction_timeout, which can't be named here while 16 is supported: an
 * unknown parameter fails the login) still stops the gateway at startup. The
 * recovery that doesn't depend on this list is the owner-run rotate-app-login
 * command (src/cli/rotate-app-login.ts, docs/operations.md).
 */
export const CLEANUP_SESSION_OPTIONS =
  '-c statement_timeout=30s -c lock_timeout=10s -c idle_in_transaction_session_timeout=0 ' +
  '-c idle_session_timeout=0 -c local_preload_libraries= -c exit_on_error=off ' +
  '-c default_transaction_read_only=off -c search_path=pg_catalog -c role=none';

/** Migration 007's values. */
export const TIMEOUT_DEFAULTS: Readonly<Record<TimeoutName, string>> = {
  statement_timeout: '5s',
  lock_timeout: '3s',
};

/** Accepted range, in ms, for each timeout (an operator may tune within it). */
export const TIMEOUT_BOUNDS_MS: Readonly<Record<TimeoutName, readonly [number, number]>> = {
  statement_timeout: [1_000, 600_000],
  lock_timeout: [100, 600_000],
};

type TimeoutName = 'statement_timeout' | 'lock_timeout';
const TIMEOUTS: readonly TimeoutName[] = ['statement_timeout', 'lock_timeout'];

const UNIT_MS: Readonly<Record<string, number>> = { us: 0.001, ms: 1, s: 1_000, min: 60_000, h: 3_600_000, d: 86_400_000 };

/**
 * A stored timeout value ('5s', '3000', '1min') in ms, or null if it isn't a
 * plain whole number with an optional unit (bounded pattern: the value is
 * whatever the role stored).
 */
export function timeoutMs(value: string): number | null {
  if (value.length > 40) return null;
  const m = /^\s{0,8}(\d{1,12})\s{0,8}(us|ms|s|min|h|d)?\s{0,8}$/.exec(value);
  if (!m) return null;
  return Number(m[1]) * UNIT_MS[m[2] ?? 'ms']!;
}

export interface RoleSettingsReport {
  /** Settings removed (names; "name@db" for per-database ones). */
  removed: string[];
  /** Timeouts set back to migration 007's values. */
  restored: string[];
}

interface Entry { perDatabase: boolean; name: string; value: string }

/** Splits a pg_db_role_setting entry ("name=value"). */
function entryOf(perDatabase: boolean, raw: string): Entry {
  const i = raw.indexOf('=');
  return i < 0
    ? { perDatabase, name: raw.toLowerCase(), value: '' }
    : { perDatabase, name: raw.slice(0, i).toLowerCase(), value: raw.slice(i + 1) };
}

/** True if `name` is one of the kept timeouts, set for every database. */
function isKept(e: Entry): e is Entry & { name: TimeoutName } {
  return !e.perDatabase && (TIMEOUTS as readonly string[]).includes(e.name);
}

/**
 * Puts the login's stored session defaults right (see the file comment).
 * Runs as the login itself (no extra rights needed), on a connection opened
 * with CLEANUP_SESSION_OPTIONS. Returns what changed.
 */
export async function normaliseRoleSettings(client: ClientBase): Promise<RoleSettingsReport> {
  const { rows } = await client.query<{ per_database: boolean; entry: string }>(
    `SELECT s.setdatabase <> 0 AS per_database, unnest(s.setconfig) AS entry
       FROM pg_catalog.pg_db_role_setting s
      WHERE s.setrole = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = session_user)
        AND s.setdatabase IN (0, (SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname = current_database()))`,
  );
  const entries = rows.map(r => entryOf(r.per_database, r.entry));
  const report: RoleSettingsReport = { removed: [], restored: [] };

  const extra = entries.filter(e => !isKept(e));
  const kept = new Map<TimeoutName, string>();
  for (const e of entries) if (isKept(e)) kept.set(e.name, e.value);

  if (extra.length > 0) {
    report.removed = extra.map(e => (e.perDatabase ? `${e.name.slice(0, 64)}@db` : e.name.slice(0, 64)));
    await client.query('ALTER ROLE SESSION_USER RESET ALL');
    const { rows: db } = await client.query<{ name: string }>('SELECT current_database() AS name');
    await client.query(`ALTER ROLE SESSION_USER IN DATABASE ${client.escapeIdentifier(db[0]!.name)} RESET ALL`);
  }

  for (const name of TIMEOUTS) {
    const value = kept.get(name);
    const ms = value === undefined ? null : timeoutMs(value);
    const [lo, hi] = TIMEOUT_BOUNDS_MS[name];
    if (ms !== null && ms >= lo && ms <= hi) {
      // Within bounds: kept (set again if RESET ALL removed it).
      if (extra.length > 0) await client.query(`ALTER ROLE SESSION_USER SET ${name} = ${client.escapeLiteral(value!)}`);
      continue;
    }
    report.restored.push(name);
    await client.query(`ALTER ROLE SESSION_USER SET ${name} = ${client.escapeLiteral(TIMEOUT_DEFAULTS[name])}`);
  }
  return report;
}
