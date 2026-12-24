import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '@gateway/config';
import type { ToolCatalog } from '@gateway/tools/registry';
import type { GitHubConnector } from '@gateway/connectors/types';
import { connectFromPool } from '@gateway/db/pool';
import { makeAad, makeResultAad, decryptPayload, encryptPayload, rehashStoredPayload } from '@gateway/crypto/payload';
import { canonicalize } from '@gateway/audit/canonical';
import { RESULT_MAX_BYTES } from '@gateway/policy/limits';
import { logger } from '@gateway/logger';
import { sanitizeFailureMessage } from '@gateway/connectors/sanitize';
import type { ActionClass } from '@gateway/tools/registry';
import { resourceAllowlistRule } from '@gateway/policy/rules/resourceAllowlist';
import { applyEventTx } from '@gateway/state-machine/repository';
import { redactPayload } from '@gateway/audit/redact';
import { recordConnectorFailure } from '@gateway/connectors/circuitBreakerWriter';
import { ReasonCode } from '@gateway/errors/codes';

export interface ExecutorConfig {
  payloadKeys: GatewayConfig['payloadKeys'];
  auditHmacKeys: GatewayConfig['auditHmacKeys'];
  redactionHmacKey: string;
  retentionDays: number;
  circuitBreakerResetSecs: number;
  resultRetentionHours: number;
}

interface ClaimedRun {
  id: string;
  toolName: string;
  actionClass: ActionClass;
  currentState: 'approved' | 'executing';
  payloadEncrypted: Buffer;
  payloadKeyId: string;
  payloadHash: string;
  actorId: string;
  idempotencyKey: string;
  catalogVersion: string | null;
  quorumThreshold: number;
}

const BREAKER_ALLOW = `
  (cb.tool_name IS NULL OR cb.tripped = false
   OR (cb.reset_at IS NOT NULL AND cb.reset_at <= clock_timestamp()))
`;

/** Finds and locks one run (approved-state or unclaimed executing-state). */
async function findOne(
  client: PoolClient,
  state: 'approved' | 'executing',
  extraWhere: string,
  failedIds: string[],
): Promise<ClaimedRun | null> {
  const { rows } = await client.query<{
    id: string; tool_name: string; action_class: ActionClass; current_state: string;
    payload_encrypted: Buffer; payload_key_id: string;
    payload_hash: string; actor_id: string;
    idempotency_key: string; catalog_version: string | null;
    quorum_threshold: number;
  }>(
    `SELECT ar.id, ar.tool_name, ar.action_class, ar.current_state,
            ar.payload_encrypted, ar.payload_key_id,
            ar.payload_hash, ar.actor_id,
            ar.idempotency_key, ar.catalog_version,
            ar.quorum_threshold
     FROM action_runs ar
     LEFT JOIN circuit_breaker cb ON cb.tool_name = ar.tool_name
     WHERE ar.current_state = $1
       ${extraWhere}
       AND ${BREAKER_ALLOW}
       AND NOT (ar.id = ANY($2::uuid[]))
     FOR UPDATE OF ar SKIP LOCKED
     LIMIT 1`,
    [state, failedIds],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    id: row.id,
    toolName: row.tool_name,
    actionClass: row.action_class,
    currentState: state,
    payloadEncrypted: row.payload_encrypted,
    payloadKeyId: row.payload_key_id,
    payloadHash: row.payload_hash,
    actorId: row.actor_id,
    idempotencyKey: row.idempotency_key,
    catalogVersion: row.catalog_version,
    quorumThreshold: Number(row.quorum_threshold),
  };
}

async function isBreakerTripped(pool: Pool, toolName: string): Promise<boolean> {
  const { rows } = await pool.query<{ tripped: boolean }>(
    `SELECT tripped FROM circuit_breaker
     WHERE tool_name = $1 AND tripped = true
       AND (reset_at IS NULL OR reset_at > clock_timestamp())`,
    [toolName],
  );
  return rows[0]?.tripped === true;
}

async function failRun(
  pool: Pool,
  runId: string,
  config: ExecutorConfig,
  error: string,
  reasonOverride: ReasonCode,
): Promise<void> {
  const c = await connectFromPool(pool);
  try {
    await c.query('BEGIN');
    await applyEventTx(
      c, runId,
      { type: 'execution_failed', error },
      config,
      { source: 'executor', reason: reasonOverride },
      undefined, undefined,
      reasonOverride,
    );
    await c.query('COMMIT');
  } catch {
    try { await c.query('ROLLBACK'); } catch { /* ignore */ }
  } finally {
    c.release();
  }
}

/**
 * Claims and runs one action run.
 * Returns true if a run was found and processed, false if the queue was empty.
 * Exported for direct use in tests.
 */
export async function claimAndRun(
  pool: Pool,
  config: ExecutorConfig,
  catalog: ToolCatalog,
  connector: GitHubConnector,
  failedIds: string[] = [],
): Promise<boolean> {
  // --- Phase 1: claim ---
  const client = await connectFromPool(pool);
  let run: ClaimedRun | null = null;
  let decryptedPayload: unknown = null;

  try {
    await client.query('BEGIN');

    // Try approved first, then unclaimed executing.
    run = await findOne(client, 'approved', '', failedIds)
       ?? await findOne(client, 'executing', 'AND ar.execution_claimed_at IS NULL', failedIds);

    if (!run) {
      await client.query('ROLLBACK');
      return false;
    }

    const aad = makeAad(run.actorId, run.idempotencyKey, run.toolName, run.catalogVersion);

    // Decrypt payload (throws if GCM auth tag fails — ciphertext tampered).
    let plaintext: string;
    try {
      plaintext = decryptPayload(config.payloadKeys, run.payloadKeyId, run.payloadEncrypted, aad);
    } catch {
      await applyEventTx(
        client, run.id,
        { type: 'execution_failed', error: 'ciphertext integrity check failed' },
        config,
        { source: 'executor', reason: ReasonCode.PAYLOAD_HASH_MISMATCH },
        undefined, undefined,
        ReasonCode.PAYLOAD_HASH_MISMATCH,
      );
      await client.query('COMMIT');
      return true;
    }
    decryptedPayload = JSON.parse(plaintext);

    // Recompute binding hash to verify payload was not tampered after encryption.
    const rehashed = rehashStoredPayload(
      config.payloadKeys, run.payloadKeyId, run.payloadEncrypted, aad,
      run.toolName, run.catalogVersion,
    );

    // For approved runs: start_execution event (state machine verifies payloadHash).
    if (run.currentState === 'approved') {
      // Defense in depth: re-validate quorum is still met before execution begins.
      if (run.quorumThreshold > 1) {
        const { rows: voteRows } = await client.query<{ cnt: string }>(
          `SELECT COUNT(*) AS cnt FROM quorum_votes WHERE action_run_id = $1`,
          [run.id],
        );
        const voteCount = Number(voteRows[0]!.cnt);
        if (voteCount < run.quorumThreshold) {
          await applyEventTx(
            client, run.id,
            { type: 'execution_failed', error: 'quorum not met at execution time' },
            config,
            { source: 'executor', reason: ReasonCode.QUORUM_NOT_MET },
            undefined, undefined,
            ReasonCode.QUORUM_NOT_MET,
          );
          await client.query('COMMIT');
          return true;
        }
      }

      const startRes = await applyEventTx(
        client, run.id,
        { type: 'start_execution', payloadHash: rehashed },
        config,
        { source: 'executor' },
      );
      if (!startRes.ok) {
        // Hash mismatch or concurrency conflict — state machine already handled it.
        await client.query('COMMIT');
        return true;
      }
    } else {
      // executing (auto-allow path): verify rehash matches stored payloadHash.
      if (rehashed !== run.payloadHash) {
        await applyEventTx(
          client, run.id,
          { type: 'execution_failed', error: 'payload hash mismatch after rehash' },
          config,
          { source: 'executor', reason: ReasonCode.PAYLOAD_HASH_MISMATCH },
          undefined, undefined,
          ReasonCode.PAYLOAD_HASH_MISMATCH,
        );
        await client.query('COMMIT');
        return true;
      }
    }

    // Re-check resourceAllowlist against current catalog (may have changed since approval).
    const verdict = resourceAllowlistRule(run.toolName, decryptedPayload, catalog);
    if (verdict.outcome === 'block') {
      const blockReason = (verdict.reason as ReasonCode | undefined) ?? ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED;
      await applyEventTx(
        client, run.id,
        { type: 'execution_failed', error: 'resource not allowed at execution time' },
        config,
        { source: 'executor', reason: blockReason },
        undefined, undefined,
        blockReason,
      );
      await client.query('COMMIT');
      return true;
    }

    // Set execution_claimed_at atomically with the state transition. updated_at restarts the
    // stale timer, so time spent waiting in the queue can't make an in-flight call look stuck.
    await client.query(
      `UPDATE action_runs SET execution_claimed_at = clock_timestamp(), updated_at = clock_timestamp()
       WHERE id = $1`,
      [run.id],
    );

    await client.query('COMMIT');
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  } finally {
    client.release();
  }

  // --- Between phases: re-check breaker (may have tripped after claim committed) ---
  if (await isBreakerTripped(pool, run.toolName)) {
    // Don't count this as a new connector error. Fail the run with BLOCKED_CIRCUIT_OPEN.
    await failRun(pool, run.id, config, 'circuit breaker tripped after claim', ReasonCode.BLOCKED_CIRCUIT_OPEN);
    return true;
  }

  // --- Phase 2: call connector ---
  const result = await connector.call(run.toolName, decryptedPayload);

  // --- Phase 3: record outcome ---
  const c2 = await connectFromPool(pool);
  try {
    await c2.query('BEGIN');
    if (result.ok) {
      const applied = await applyEventTx(
        c2, run.id,
        { type: 'execution_succeeded' },
        config,
        { source: 'executor' },
      );
      const redacted = redactPayload(result.data, catalog.lookup(run.toolName), config.redactionHmacKey);
      await c2.query(
        `UPDATE action_runs SET execution_result = $1 WHERE id = $2`,
        [JSON.stringify(redacted), run.id],
      );
      if (applied.ok) await storeOutput(c2, config, run, result.data);
    } else {
      const auditMeta = {
        source: 'executor',
        transient: result.transient,
        ...(result.statusCode !== undefined ? { status_code: result.statusCode } : {}),
      };
      // A side-effecting call that timed out or got a 5xx may still have taken effect.
      const indeterminate = result.transient && run.actionClass !== 'read';
      const applied = indeterminate
        ? await applyEventTx(c2, run.id, { type: 'execution_outcome_unknown' }, config, auditMeta)
        : await applyEventTx(
          c2, run.id,
          { type: 'execution_failed', error: result.message },
          config, auditMeta,
          undefined, undefined,
          ReasonCode.EXECUTION_FAILED,
        );
      if (applied.ok) {
        await c2.query(
          `UPDATE action_runs SET failure_status = $1, failure_message = $2 WHERE id = $3`,
          [result.statusCode ?? null, sanitizeFailureMessage(result.message) || 'Connector call failed', run.id],
        );
      }
      // Only record a breaker failure for server-side outages (5xx, network errors).
      // Client errors (4xx) mean the target resource is missing/forbidden, not that
      // the connector is down — they must not trip the breaker globally.
      if (result.transient) {
        await recordConnectorFailure(c2, run.toolName, config.circuitBreakerResetSecs);
      }
    }
    await c2.query('COMMIT');
  } catch (err) {
    try { await c2.query('ROLLBACK'); } catch { /* ignore */ }
    c2.release();
    throw err;
  }
  c2.release();

  return true;
}

/**
 * Stores the encrypted tool output for the owning agent. Never throws and never aborts the
 * caller's transaction: success is recorded whether or not the output can be kept.
 */
async function storeOutput(
  client: PoolClient,
  config: ExecutorConfig,
  run: ClaimedRun,
  data: unknown,
): Promise<void> {
  let sealed: { ciphertext: Buffer; keyId: string } | null = null;
  let tooLarge = false;
  try {
    const canonical = canonicalize(data);
    if (Buffer.byteLength(canonical, 'utf8') > RESULT_MAX_BYTES) {
      tooLarge = true;
    } else {
      sealed = encryptPayload(config.payloadKeys, canonical, makeResultAad(run.id, run.actorId, run.toolName));
    }
  } catch (err) {
    logger.error({ runId: run.id, err: (err as Error).message }, 'executor: could not seal tool output; run stays executed without it');
    return;
  }

  await client.query('SAVEPOINT store_output');
  try {
    await client.query(
      `UPDATE action_runs
          SET result_encrypted  = $1,
              result_key_id     = $2,
              result_too_large  = $3,
              result_expires_at = CASE WHEN $1::bytea IS NULL THEN NULL
                                       ELSE clock_timestamp() + make_interval(hours => $4) END
        WHERE id = $5`,
      [sealed?.ciphertext ?? null, sealed?.keyId ?? null, tooLarge, config.resultRetentionHours, run.id],
    );
    await client.query('RELEASE SAVEPOINT store_output');
  } catch (err) {
    await client.query('ROLLBACK TO SAVEPOINT store_output');
    logger.error({ runId: run.id, err: (err as Error).message }, 'executor: could not store tool output; run stays executed without it');
  }
}
