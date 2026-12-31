/**
 * Size limits on what the database login (agentgate_app) can write, and the
 * column lists that read login-writable rows without loading an oversized
 * value whole. Must match migrations/032_size_limits.sql (tested).
 *
 * Before migration 032 the login could insert an audit event of any size
 * (reproduced with 50 MB), and events can't be deleted: every batched read of
 * events loaded it whole, every time. The limits hold for new rows (NOT VALID
 * checks); rows written before stay, and the reads here leave their variable
 * columns out:
 *  - an audit event over AUDIT_EVENT_MAX_BYTES is read without its variable
 *    columns (oversized: true) and is never verified (src/audit/chain.ts);
 *  - an oversized run column is read as a value that can never match what the
 *    run's audit events prove (so the run is refused, with a reason), never as
 *    NULL (NULL means "not there" to some checks).
 *
 * AUDIT_EVENT_MAX_BYTES: the largest event the gateway writes is a proposal of
 * a 256 KiB payload whose every value is a number (each becomes a 23-byte
 * redaction token): about 3 MB, measured in test/sizeLimits. 16 MiB leaves a
 * margin of 4x.
 */
import type { Queryable } from '../audit/proof';

const MiB = 1024 * 1024;

export const SIZE_LIMITS = {
  /** audit_events.byte_size: payload_redacted and metadata (as text), hmac_key_id, actor_id, tool_name, event_type. */
  auditEventBytes: 16 * MiB,
  /** action_runs.catalog_version (the gateway writes a 64-character hash). */
  catalogVersionBytes: 128,
  /** action_runs.payload_key_id and result_key_id (ring key ids). */
  keyIdBytes: 128,
  /** action_runs.payload_encrypted (a payload is at most 256 KiB). */
  payloadCiphertextBytes: 4 * MiB,
  /** action_runs.execution_result (a redacted result: at most 256 kB of connector output, expanded by redaction). */
  executionResultBytes: 16 * MiB,
  /** quorum_votes.approver_id and payload_hash. */
  approverIdBytes: 128,
} as const;

export const AUDIT_EVENT_MAX_BYTES = SIZE_LIMITS.auditEventBytes;

/** Fixed columns of an event row (hashes, ids, times), counted on top of byte_size. */
export const EVENT_ROW_OVERHEAD_BYTES = 512;
/**
 * Most bytes of events one query returns (EVENT_ROW_OVERHEAD_BYTES per row plus its
 * byte_size), and most that all loads in the process hold at once (src/db/byteBudget.ts):
 * exactly one event at the limit.
 */
export const EVENT_READ_BUDGET_BYTES = AUDIT_EVENT_MAX_BYTES + EVENT_ROW_OVERHEAD_BYTES;
/** Most rows one query returns, whatever their size. */
export const EVENT_READ_MAX_ROWS = 5000;

/** Stands in for an oversized key id or catalog version: never a real one (they have no '!'). */
export const OVERSIZED_TEXT = '!oversized';

const q = (alias: string) => (alias ? `${alias}.` : '');

/**
 * Every audit_events column, as chainedEventFromRow reads them, plus byte_size.
 * An event over the limit comes back with payload_redacted and metadata NULL and
 * hmac_key_id OVERSIZED_TEXT (the database never sends the value). `maxBytes`: a lower
 * limit (the caller compares byte_size with it, and loads a larger event on its own).
 */
export function eventColumns(alias = '', maxBytes = AUDIT_EVENT_MAX_BYTES): string {
  const a = q(alias);
  const ok = `${a}byte_size <= ${Math.min(maxBytes, AUDIT_EVENT_MAX_BYTES)}`;
  return [
    `${a}seq_no`, `${a}action_run_id`, `${a}event_type`, `${a}actor_id`, `${a}tool_name`, `${a}payload_hash`,
    `CASE WHEN ${ok} THEN ${a}payload_redacted END AS payload_redacted`,
    `CASE WHEN ${ok} THEN ${a}metadata END AS metadata`,
    `${a}prev_event_hash`, `${a}event_hash`,
    `CASE WHEN ${ok} THEN ${a}hmac_key_id ELSE '${OVERSIZED_TEXT}' END AS hmac_key_id`,
    `${a}created_at`, `${a}hash_version`, `${a}byte_size`,
  ].join(', ');
}

/** hmac_key_id alone, bounded (for reads that select a few event columns). */
export function eventKeyIdColumn(alias = '', as = 'hmac_key_id'): string {
  const a = q(alias);
  return `CASE WHEN ${a}byte_size <= ${AUDIT_EVENT_MAX_BYTES} THEN ${a}hmac_key_id ELSE '${OVERSIZED_TEXT}' END AS ${as}`;
}

/** A text column of action_runs, bounded: an oversized value reads as OVERSIZED_TEXT (NULL stays NULL). */
export function boundedText(column: string, limit: number, alias = '', as = column): string {
  const a = q(alias);
  return `CASE WHEN ${a}${column} IS NULL OR octet_length(${a}${column}) <= ${limit} THEN ${a}${column} ELSE '${OVERSIZED_TEXT}' END AS ${as}`;
}

/**
 * action_runs.payload_encrypted, bounded: an oversized value reads as one zero
 * byte, which never decrypts (the run is refused with a reason). Not NULL:
 * NULL means "erased", which some checks skip.
 */
export function boundedCiphertext(alias = '', as = 'payload_encrypted'): string {
  const a = q(alias);
  return `CASE WHEN ${a}payload_encrypted IS NULL OR octet_length(${a}payload_encrypted) <= ${SIZE_LIMITS.payloadCiphertextBytes} THEN ${a}payload_encrypted ELSE '\\x00'::bytea END AS ${as}`;
}

/** action_runs.payload_key_id, bounded. */
export function boundedPayloadKeyId(alias = '', as = 'payload_key_id'): string {
  return boundedText('payload_key_id', SIZE_LIMITS.keyIdBytes, alias, as);
}

/** action_runs.execution_result, bounded (not proof: the executed event carries its hash). Oversized reads as NULL. */
export function boundedExecutionResult(alias = '', as = 'execution_result'): string {
  const a = q(alias);
  return `CASE WHEN octet_length(${a}execution_result::text) <= ${SIZE_LIMITS.executionResultBytes} THEN ${a}execution_result END AS ${as}`;
}

/** What every tool on an older schema is told: the event reads above need audit_events.byte_size. */
export const PRE_032_PROBLEM = 'database schema is out of date: apply migration 032 (npm run migrate)';

/**
 * PRE_032_PROBLEM if this database doesn't have migration 032 yet, else null. Every
 * event read selects byte_size, so a CLI run against an older schema would otherwise
 * fail on its first read with a bare "column does not exist".
 */
export async function schemaProblem(db: { query: Queryable['query'] }): Promise<string | null> {
  const { rows } = await db.query<{ ok: boolean }>(
    `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass('public.audit_events') AND attname = 'byte_size' AND NOT attisdropped) AS ok`);
  return rows[0]?.ok === true ? null : PRE_032_PROBLEM;
}
