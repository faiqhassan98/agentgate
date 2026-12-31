import { performance } from 'node:perf_hooks';
import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '@gateway/config';
import type { ToolCatalog } from '@gateway/tools/registry';
import type { ConnectorResult, GitHubConnector } from '@gateway/connectors/types';
import { isUnavailableError, withClient } from '@gateway/db/pool';
import { SafeMessageError } from '@gateway/logging/safeError';
import { makeAad, makeResultAad, decryptPayload, encryptPayload, rehashStoredPayload } from '@gateway/crypto/payload';
import { canonicalize, failureMessageMac, resultHash } from '@gateway/audit/canonical';
import { RESULT_MAX_BYTES } from '@gateway/policy/limits';
import { logger } from '@gateway/logger';
import { sanitizeFailureMessage } from '@gateway/connectors/sanitize';
import type { ActionClass } from '@gateway/tools/registry';
import { resourceAllowlistRule } from '@gateway/policy/rules/resourceAllowlist';
import { applyEventTx } from '@gateway/state-machine/repository';
import { redactPayload } from '@gateway/audit/redact';
import { recordConnectorFailure } from '@gateway/connectors/circuitBreakerWriter';
import { breakerBlocksSql } from '@gateway/connectors/breakerRule';
import { ReasonCode } from '@gateway/errors/codes';
import { appendAuditEvent } from '@gateway/audit/writer';
import { executionClaimTag } from '@gateway/audit/tags';
import { walkVerified } from '@gateway/audit/proposals';
import type { RunIndex } from '@gateway/runIndex';
import { attempt, proveExecution, runRowColumns, type ProofCheck, type RunRow } from '@gateway/audit/proof';
import { boundedCiphertext, boundedPayloadKeyId } from '@gateway/db/sizeLimits';

export interface ExecutorConfig {
  payloadKeys: GatewayConfig['payloadKeys'];
  auditHmacKeys: GatewayConfig['auditHmacKeys'];
  redactionHmacKey: string;
  retentionDays: number;
  circuitBreakerResetSecs: number;
  resultRetentionHours: number;
  /** Who may approve (the proof checks every approver). */
  identityMode: GatewayConfig['identityMode'];
  approverId: string;
  /** An approval or auto-allow older than this (DB time from its audit event) is not executed. */
  executionWindowSecs: number;
  /** The gateway's run index (src/runIndex): where to look for work. Without one, the walk (CLIs, tests). */
  runIndex?: RunIndex;
}

/**
 * A run the executor claimed. Every field was proven from the HMAC-verified
 * audit chain (src/audit/proof.ts) before the claim committed: the connector is
 * only ever called with these values.
 */
interface ClaimedRun {
  id: string;
  correlationId: string;
  toolName: string;
  actionClass: ActionClass;
  currentState: 'approved' | 'executing';
  payloadHash: string;
  actorId: string;
  idempotencyKey: string;
  catalogVersion: string | null;
}

/** The locked run row, as stored. Nothing here is trusted until proveExecution passes. */
type LockedRow = RunRow & {
  current_state: 'approved' | 'executing';
  approved_by: string | null;
  payload_encrypted: Buffer | null;
  payload_key_id: string | null;
};

/**
 * A tool is allowed unless its breaker row is a trip that is still running and
 * could be the gateway's: reset_at ahead of the clock by at most this
 * instance's CIRCUIT_BREAKER_RESET_SECONDS (+ 2 s). A trip with no reset_at or
 * one further ahead was not written by the gateway (the database login can
 * write this table) and is ignored (the policy rule reports it). $4 = reset seconds.
 * The rule is shared (connectors/breakerRule.ts).
 */
const BREAKER_ALLOW = `(cb.tool_name IS NULL OR NOT ${breakerBlocksSql('cb', 'clock_timestamp()', '$4')})`;

/**
 * The runs the executor may pick up: approved, or executing and never claimed,
 * and with a verified proposal (src/audit/proposals.ts). A row the gateway never
 * wrote is skipped here, with nothing written for it, so junk rows can't keep
 * the executor busy failing them one at a time; recover-runs removes them.
 */
export interface Eligible { approved: string[]; executing: string[] }

export async function eligibleRuns(pool: Pool, config: ExecutorConfig, want: number): Promise<Eligible> {
  const idx = config.runIndex;
  if (idx) {
    // The index's hints (this instance's own committed changes applied first). findOne
    // still selects by the row's state, and the proof decides.
    await idx.freshen();
    const c = idx.executorCandidates();
    if (!idx.firstBuild) return c;
    // Until the first build is done: the ids found so far plus the walk.
    const w = await walkEligible(pool, config, want);
    return { approved: [...new Set([...c.approved, ...w.approved])], executing: [...new Set([...c.executing, ...w.executing])] };
  }
  return walkEligible(pool, config, want);
}

async function walkEligible(pool: Pool, config: ExecutorConfig, want: number): Promise<Eligible> {
  const keys = config.auditHmacKeys;
  const [approved, executing] = await Promise.all([
    walkVerified(pool, keys, 'approved', '', [], want, { site: 'executor' }),
    walkVerified(pool, keys, 'executing', 'AND execution_claimed_at IS NULL', [], want, { site: 'executor' }),
  ]);
  return { approved, executing };
}

/**
 * Finds and locks one run (approved-state or unclaimed executing-state) among `ids`.
 *
 * ONLY_BY_ID: a query that is given run ids and also checks their state must look the
 * ids up. An index on the state would match too, and with statistics from before a
 * flood the planner expects one row there and reads the whole state instead. Comparing
 * (current_state || '') is the same check, but no index serves it.
 */
async function findOne(
  client: PoolClient,
  state: 'approved' | 'executing',
  extraWhere: string,
  failedIds: string[],
  ids: string[],
  resetSecs: number,
): Promise<LockedRow | null> {
  if (ids.length === 0) return null;
  const { rows } = await client.query<LockedRow>(
    `SELECT ${runRowColumns('ar')}, ar.current_state, ar.approved_by, ${boundedCiphertext('ar')}, ${boundedPayloadKeyId('ar')}
     FROM action_runs ar
     LEFT JOIN circuit_breaker cb ON cb.tool_name = ar.tool_name
     WHERE (ar.current_state || '') = $1 -- ONLY_BY_ID
       ${extraWhere}
       AND ${BREAKER_ALLOW}
       AND NOT (ar.id = ANY($2::uuid[]))
       AND ar.id = ANY($3::uuid[])
     FOR UPDATE OF ar SKIP LOCKED
     LIMIT 1`,
    [state, failedIds, ids, resetSecs],
  );
  const row = rows[0];
  if (!row) return null;
  return { ...row, risk_tier: Number(row.risk_tier), quorum_threshold: Number(row.quorum_threshold) };
}

async function isBreakerTripped(pool: Pool, toolName: string, resetSecs: number): Promise<boolean> {
  const { rows } = await pool.query<{ tripped: boolean }>(
    `SELECT tripped FROM circuit_breaker
      WHERE tool_name = $1 AND ${breakerBlocksSql('circuit_breaker', 'clock_timestamp()', '$2')}`,
    [toolName, resetSecs],
  );
  return rows[0]?.tripped === true;
}

/**
 * An outcome the executor knows but has not recorded yet, because the database
 * went away. Every record is tied to one claim: it applies only while the run
 * still carries exactly the execution_claimed_at this executor wrote, so it can
 * never touch a run another executor claimed.
 *
 *  - result:       the connector call returned. Recorded as executed / failed /
 *                  outcome_unknown, from 'executing' or (a late result) from
 *                  'outcome_unknown'.
 *  - not_executed: the connector was never called (the claim's COMMIT outcome
 *                  was unknown, or the breaker could not be checked or had
 *                  tripped). Recorded as failed, only from 'executing'.
 *
 * The connector is never called again for a queued outcome: the queue holds
 * results, not calls.
 */
export type PendingOutcome =
  | { kind: 'result'; run: ClaimedRun; claimedAt: string; result: ConnectorResult }
  | { kind: 'not_executed'; runId: string; claimedAt: string; reason: ReasonCode; error: string };

const runIdOf = (o: PendingOutcome): string => (o.kind === 'result' ? o.run.id : o.runId);

/** A queued outcome that keeps failing for a reason we don't recognise is logged at most this often. */
export const OUTCOME_RETRY_LOG_INTERVAL_MS = 60_000;

/** What a flush pass found. */
export type FlushResult =
  /** The database was unavailable: everything not yet recorded is still queued. */
  | 'unavailable'
  /** The database answered. The queue may still hold outcomes that failed for another reason. */
  | 'available';

/**
 * Outcomes the executor knows but has not recorded yet. An outcome is never
 * dropped: it leaves the queue only once it is recorded, or once the run no
 * longer carries its claim (recordOutcome returns false).
 */
export class OutcomeQueue {
  private items: PendingOutcome[] = [];
  private flushing: Promise<FlushResult> | null = null;
  /** Per run: when a "still failing" error was last logged. */
  private readonly lastLogged = new Map<string, number>();

  get size(): number { return this.items.length; }
  runIds(): string[] { return this.items.map(runIdOf); }
  push(o: PendingOutcome): void {
    this.items.push(o);
    logger.warn({ step: 'executor_outcome_queued', runId: runIdOf(o), kind: o.kind },
      'executor: could not record the outcome; it is queued and will be retried');
  }

  /**
   * Tries every queued outcome once. Stops at the first one that fails because
   * the database is unavailable (it and the rest stay queued). One that fails
   * for any other reason stays queued too, is logged (at most once a minute
   * per run), and the others are still tried: each is for a different run, so
   * order doesn't matter. Concurrent calls share one pass.
   */
  flush(pool: Pool, config: ExecutorConfig, catalog: ToolCatalog): Promise<FlushResult> {
    this.flushing ??= this.flushOnce(pool, config, catalog).finally(() => { this.flushing = null; });
    return this.flushing;
  }

  private async flushOnce(pool: Pool, config: ExecutorConfig, catalog: ToolCatalog): Promise<FlushResult> {
    for (const o of [...this.items]) {
      const runId = runIdOf(o);
      try {
        const applied = await recordOutcome(pool, config, catalog, o);
        logger.info({ step: 'executor_outcome_recorded', runId, kind: o.kind, applied },
          applied ? 'executor: queued outcome recorded' : 'executor: queued outcome no longer applies to the run; nothing written');
      } catch (err) {
        if (isUnavailableError(err)) return 'unavailable';
        const now = performance.now();
        const last = this.lastLogged.get(runId);
        if (last === undefined || now - last >= OUTCOME_RETRY_LOG_INTERVAL_MS) {
          this.lastLogged.set(runId, now);
          logger.error({ step: 'executor_outcome_retry', runId, kind: o.kind, err },
            'executor: could not record a queued outcome; keeping it and retrying');
        }
        continue;
      }
      this.items = this.items.filter(x => x !== o);
      this.lastLogged.delete(runId);
    }
    return 'available';
  }
}

/**
 * Records one outcome in its own transaction. Returns false (writes nothing)
 * when the run no longer carries this claim or is past the state the outcome
 * applies to: e.g. a retry after a COMMIT that did land, or a run another
 * executor claimed after this claim's COMMIT never landed.
 */
async function recordOutcome(
  pool: Pool,
  config: ExecutorConfig,
  catalog: ToolCatalog,
  o: PendingOutcome,
): Promise<boolean> {
  const runId = runIdOf(o);
  return withClient(pool, async c => {
    try {
      await c.query('BEGIN');
      const { rows } = await c.query<{ current_state: string }>(
        `SELECT current_state FROM action_runs
          WHERE id = $1 AND execution_claimed_at = $2::timestamptz
          FOR UPDATE`,
        [runId, o.claimedAt],
      );
      const state = rows[0]?.current_state;
      const applies = o.kind === 'not_executed'
        ? state === 'executing'
        : state === 'executing' || state === 'outcome_unknown';
      if (!applies) {
        await c.query('ROLLBACK');
        return false;
      }

      if (o.kind === 'not_executed') {
        await applyEventTx(
          c, runId,
          { type: 'execution_failed', error: o.error },
          config,
          { source: 'executor', reason: o.reason },
          undefined, undefined,
          o.reason,
        );
      } else {
        await recordResultTx(c, config, catalog, o.run, o.result);
      }
      await c.query('COMMIT');
      return true;
    } catch (err) {
      try { await c.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  });
}

/** The connector's result, inside the caller's transaction. Each write happens only if the transition applied. */
async function recordResultTx(
  c: PoolClient,
  config: ExecutorConfig,
  catalog: ToolCatalog,
  run: ClaimedRun,
  result: ConnectorResult,
): Promise<void> {
  if (result.ok) {
    const redacted = redactPayload(result.data, catalog.lookup(run.toolName), config.redactionHmacKey);
    // The hash of the stored (redacted) result goes into the HMAC'd event: the row's
    // execution_result can be rewritten by the database login, the event can't.
    const hash = resultHash(redacted);
    const applied = await applyEventTx(
      c, run.id,
      { type: 'execution_succeeded' },
      config,
      { source: 'executor', ...(hash !== null ? { result_hash: hash } : {}) },
    );
    if (!applied.ok) return;
    await c.query(
      `UPDATE action_runs SET execution_result = $1 WHERE id = $2`,
      [JSON.stringify(redacted), run.id],
    );
    await storeOutput(c, config, run, result.data);
    return;
  }

  const failureMessage = sanitizeFailureMessage(result.message) || 'Connector call failed';
  // The failure details an agent reads are checked against this HMAC'd event: the
  // status code is in it, the message only as a MAC (the message stays out of the
  // audit log; the database login can rewrite the row's copy, not the event).
  const macKey = config.auditHmacKeys.keys.get(config.auditHmacKeys.activeKeyId);
  const auditMeta = {
    source: 'executor',
    transient: result.transient,
    ...(result.statusCode !== undefined ? { status_code: result.statusCode } : {}),
    ...(macKey !== undefined ? { failure_message_mac: failureMessageMac(macKey, failureMessage) } : {}),
  };
  // A side-effecting call that timed out or got a 5xx may still have taken effect.
  const indeterminate = result.transient && run.actionClass !== 'read';
  const applied = indeterminate
    ? await applyEventTx(c, run.id, { type: 'execution_outcome_unknown' }, config, auditMeta)
    : await applyEventTx(
      c, run.id,
      { type: 'execution_failed', error: result.message },
      config, auditMeta,
      undefined, undefined,
      ReasonCode.EXECUTION_FAILED,
    );
  if (!applied.ok) return;
  await c.query(
    `UPDATE action_runs SET failure_status = $1, failure_message = $2 WHERE id = $3`,
    [result.statusCode ?? null, failureMessage, run.id],
  );
  // Only record a breaker failure for server-side outages (5xx, network errors).
  // Client errors (4xx) mean the target resource is missing/forbidden, not that
  // the connector is down — they must not trip the breaker globally.
  if (result.transient) {
    await recordBreakerFailure(c, run.id, run.toolName, config.circuitBreakerResetSecs);
  }
}

/**
 * Counts a connector failure towards the tool's circuit breaker, inside the
 * outcome transaction but behind a savepoint: if the breaker row can't be
 * updated (whatever the database login left in it), the outcome is still
 * recorded and the failure is logged. A lost connection still fails the whole
 * transaction (the outcome is queued and retried).
 */
async function recordBreakerFailure(c: PoolClient, runId: string, toolName: string, resetSecs: number): Promise<void> {
  await c.query('SAVEPOINT breaker_update');
  try {
    await recordConnectorFailure(c, toolName, resetSecs);
    await c.query('RELEASE SAVEPOINT breaker_update');
  } catch (err) {
    if (isUnavailableError(err)) throw err;
    await c.query('ROLLBACK TO SAVEPOINT breaker_update');
    logger.error({ step: 'breaker_update_failed', security: true, runId, err },
      'executor: the circuit breaker could not be updated; the outcome is recorded without it');
  }
}

/**
 * Records an outcome now. If that fails for any reason, the outcome is queued
 * (never lost). An unavailable database is rethrown so the loop backs off;
 * any other error is logged and the loop carries on.
 */
async function recordOrQueue(
  pool: Pool,
  config: ExecutorConfig,
  catalog: ToolCatalog,
  queue: OutcomeQueue,
  o: PendingOutcome,
): Promise<void> {
  try {
    await recordOutcome(pool, config, catalog, o);
  } catch (err) {
    queue.push(o);
    if (isUnavailableError(err)) throw err;
    logger.error({ step: 'executor_record_outcome', runId: runIdOf(o), kind: o.kind, err },
      'executor: could not record the outcome; it is queued and will be retried');
  }
}

/**
 * An unexpected error on one run (in the claim transaction, already rolled
 * back). A transaction conflict (SQLSTATE class 40) only skips the run for a
 * moment. Anything else is logged and the run failed closed in a transaction of
 * its own: NOT_EXECUTED, audited, the connector not called. If even that fails,
 * the run is skipped for RUN_QUARANTINE_MS. Rethrows only an unavailable database.
 */
async function isolateRun(
  pool: Pool, config: ExecutorConfig, runId: string, err: unknown, failedIds: string[], skip: SkipRun,
): Promise<void> {
  failedIds.push(runId); // not again in this poll, whatever happens below
  const code = (err as { code?: unknown } | null)?.code;
  if (typeof code === 'string' && code.startsWith('40')) {
    skip(runId, RUN_CONFLICT_SKIP_MS);
    logger.warn({ step: 'executor_run_conflict', runId, code }, 'executor: transaction conflict on this run; trying it again shortly');
    return;
  }
  logger.error({ step: 'executor_run_error', runId, err },
    'executor: unexpected error on this run; failing it closed (connector not called)');
  try {
    await withClient(pool, async c => {
      try {
        await c.query('BEGIN');
        const { rows } = await c.query<{ id: string }>(
          `SELECT id FROM action_runs
            WHERE id = $1 AND (current_state = 'approved' OR (current_state = 'executing' AND execution_claimed_at IS NULL))
            FOR UPDATE SKIP LOCKED`,
          [runId],
        );
        if (rows[0]) {
          const r = await applyEventTx(
            c, runId,
            { type: 'execution_failed', error: 'unexpected executor error; connector not called' },
            config,
            { source: 'executor', reason: ReasonCode.NOT_EXECUTED, check: 'executor_error' },
            undefined, undefined,
            ReasonCode.NOT_EXECUTED,
          );
          if (!r.ok) throw new SafeMessageError('executor: could not fail the run closed', { reason: r.reason });
        }
        await c.query('COMMIT');
      } catch (e) {
        try { await c.query('ROLLBACK'); } catch { /* ignore */ }
        throw e;
      }
    });
  } catch (e2) {
    if (isUnavailableError(e2)) throw e2;
    skip(runId, RUN_QUARANTINE_MS);
    logger.error({ step: 'executor_run_quarantined', runId, skip_ms: RUN_QUARANTINE_MS, err: e2 },
      'executor: could not fail the run closed either; skipping it for a while');
  }
}

/**
 * The run could not be proven: record it as failed (audited, in the claim
 * transaction) and log it. The connector is not called.
 */
async function refuseUnproven(
  client: PoolClient, config: ExecutorConfig, row: LockedRow, check: ProofCheck, detail: string,
): Promise<void> {
  const expired = check === 'execution_window';
  const reason = expired ? ReasonCode.EXECUTION_WINDOW_EXPIRED : ReasonCode.AUDIT_PROOF_FAILED;
  if (expired) {
    logger.warn({ step: 'executor_window_expired', runId: row.id, correlationId: row.correlation_id, detail },
      'executor: the approval or auto-allow is older than the execution window; connector not called');
  } else {
    logger.error({ step: 'executor_proof_refused', security: true, runId: row.id, correlationId: row.correlation_id, check, detail },
      'executor: the run could not be proven from the audit log; connector not called');
  }
  await applyEventTx(
    client, row.id,
    { type: 'execution_failed', error: expired ? 'authorisation older than the execution window' : 'not proven from the audit log' },
    config,
    { source: 'executor', reason, check },
    undefined, undefined,
    reason,
  );
}

/** A run that hit a transaction conflict (SQLSTATE class 40) is skipped this long, then tried again. */
export const RUN_CONFLICT_SKIP_MS = 5_000;
/** A run that hit an unexpected error and could not even be failed closed is skipped this long. */
export const RUN_QUARANTINE_MS = 5 * 60_000;

/** Tells the caller to skip a run for `ms` (the executor loop keeps the list across polls). */
export type SkipRun = (runId: string, ms: number) => void;

/**
 * Claims and runs one action run.
 * Returns true if a run was found and processed, false if the queue was empty.
 * Outcomes that could not be recorded because the database went away are put
 * on `queue` (and the error is rethrown); the executor loop records them later.
 *
 * Each run is isolated: an unexpected error on the run found (anything but an
 * unavailable database) is logged and the run is failed closed (NOT_EXECUTED,
 * audited; the connector is not called), or, if even that fails, skipped via
 * `skip`. It never propagates, so one run can't stop the others.
 * Exported for direct use in tests.
 */
export async function claimAndRun(
  pool: Pool,
  config: ExecutorConfig,
  catalog: ToolCatalog,
  connector: GitHubConnector,
  failedIds: string[] = [],
  queue: OutcomeQueue = new OutcomeQueue(),
  skip: SkipRun = () => undefined,
  eligible?: Eligible,
): Promise<boolean> {
  const runs = eligible ?? await eligibleRuns(pool, config, failedIds.length + 1);
  // --- Phase 1: claim ---
  let foundId: string | null = null;
  let commitUnknown = false;
  let claimed: { run: ClaimedRun; payload: unknown; claimedAt: string } | 'done' | 'empty';
  try {
    claimed = await withClient(pool, async (client): Promise<{ run: ClaimedRun; payload: unknown; claimedAt: string } | 'done' | 'empty'> => {
    try {
      await client.query('BEGIN');

      // Try approved first, then unclaimed executing.
      const row = await findOne(client, 'approved', '', failedIds, runs.approved, config.circuitBreakerResetSecs)
         ?? await findOne(client, 'executing', 'AND ar.execution_claimed_at IS NULL', failedIds, runs.executing, config.circuitBreakerResetSecs);

      if (!row) {
        await client.query('ROLLBACK');
        return 'empty';
      }
      foundId = row.id;

      // The gate. On this transaction's client, with the row locked: prove from the
      // HMAC-verified audit chain that this exact run is authorised now. Nothing the
      // row says is used unless the chain proves it.
      const { rows: nowRows } = await client.query<{ now: Date }>('SELECT clock_timestamp() AS now');
      const proof = await attempt(() => proveExecution(
        client, config.auditHmacKeys,
        { identityMode: config.identityMode, approverId: config.approverId, executionWindowSecs: config.executionWindowSecs },
        row, row.current_state, nowRows[0]!.now,
      ));
      if (!proof.ok) {
        await refuseUnproven(client, config, row, proof.check, proof.detail);
        await client.query('COMMIT');
        return 'done';
      }
      const p = proof.value.proposal;
      const run: ClaimedRun = {
        id: p.runId,
        correlationId: p.correlationId,
        toolName: p.toolName,
        actionClass: p.actionClass as ActionClass,
        currentState: row.current_state,
        payloadHash: p.payloadHash,
        actorId: p.actorId,
        idempotencyKey: p.idempotencyKey,
        catalogVersion: p.catalogVersion,
      };

      // The payload: decrypted with associated data built from the proven values, so a
      // ciphertext from any other run (or with any other binding) fails here.
      const aad = makeAad(run.actorId, run.idempotencyKey, run.toolName, run.catalogVersion);
      const keyId = row.payload_key_id ?? config.payloadKeys.activeKeyId;
      let plaintext: string;
      let rehashed: string;
      try {
        if (!row.payload_encrypted) throw new SafeMessageError('no stored payload');
        plaintext = decryptPayload(config.payloadKeys, keyId, row.payload_encrypted, aad);
        rehashed = rehashStoredPayload(config.payloadKeys, keyId, row.payload_encrypted, aad, run.toolName, run.catalogVersion);
      } catch {
        logger.error({ step: 'executor_payload_refused', security: true, runId: run.id, correlationId: run.correlationId },
          'executor: the stored payload does not decrypt for this run; connector not called');
        await applyEventTx(
          client, run.id,
          { type: 'execution_failed', error: 'ciphertext integrity check failed' },
          config,
          { source: 'executor', reason: ReasonCode.PAYLOAD_HASH_MISMATCH },
          undefined, undefined,
          ReasonCode.PAYLOAD_HASH_MISMATCH,
        );
        await client.query('COMMIT');
        return 'done';
      }
      const payload: unknown = JSON.parse(plaintext);

      // For approved runs: start_execution event (state machine verifies payloadHash).
      if (run.currentState === 'approved') {
        const startRes = await applyEventTx(
          client, run.id,
          { type: 'start_execution', payloadHash: rehashed },
          config,
          { source: 'executor' },
        );
        if (!startRes.ok) {
          // Hash mismatch or concurrency conflict — state machine already handled it.
          await client.query('COMMIT');
          return 'done';
        }
        if (startRes.state !== 'executing') {
          // The state machine failed the run (the payload hash differs): no claim, no call.
          await client.query('COMMIT');
          return 'done';
        }
      } else {
        // executing (auto-allow path): verify rehash matches the proven payloadHash.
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
          return 'done';
        }
      }

      // Re-check resourceAllowlist against current catalog (may have changed since approval).
      const verdict = resourceAllowlistRule(run.toolName, payload, catalog);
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
        return 'done';
      }

      // Set execution_claimed_at atomically with the state transition. updated_at restarts the
      // stale timer, so time spent waiting in the queue can't make an in-flight call look stuck.
      // The claim time is read back at full precision (ISO 8601, microseconds, UTC): it identifies
      // this claim if the COMMIT outcome turns out to be unknown.
      const { rows: claimRows } = await client.query<{ claimed_at: string }>(
        `UPDATE action_runs SET execution_claimed_at = clock_timestamp(), updated_at = clock_timestamp()
         WHERE id = $1
         RETURNING to_char(execution_claimed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS claimed_at`,
        [run.id],
      );
      const claimedAt = claimRows[0]?.claimed_at;
      if (!claimedAt) throw new SafeMessageError('executor: claim update matched no row');
      // The claim is in the audit chain too, at most once per run: a later claim of the same
      // run, whatever the row says, is refused as a replay (proveExecution), and the claim tag
      // (same for every instance, unknown to the database login) is unique per run, so a
      // second genuine claim can't be recorded while a junk claim can't take its place.
      const claimTag = executionClaimTag(config.auditHmacKeys, run.id, proof.value.proposal.event.hmacKeyId);
      if (claimTag === null) throw new SafeMessageError('executor: the proposal\'s audit key is not in the key ring');
      await appendAuditEvent(client, {
        actionRunId: run.id, correlationId: run.correlationId, eventType: 'execution_claimed',
        actorId: run.actorId, toolName: run.toolName, payloadHash: run.payloadHash,
        metadata: {
          claimed_at: claimedAt, authorised_by_seq: proof.value.authorisedBySeq, authorisation: proof.value.authorisation.kind,
          claim_tag: claimTag,
        },
      }, config.auditHmacKeys);

      try {
        await client.query('COMMIT');
      } catch (err) {
        // We can't tell whether the claim committed. The connector is not called. If it did
        // commit, the run is executing under this claim and nobody else will call it: record
        // that it was not executed, for exactly this claim. If it didn't, the record finds no
        // run with this claim time and writes nothing; the run is claimed again as usual.
        queue.push({
          kind: 'not_executed', runId: run.id, claimedAt,
          reason: ReasonCode.NOT_EXECUTED, error: 'claim commit outcome unknown; connector not called',
        });
        commitUnknown = true;
        throw err;
      }
      return { run, payload, claimedAt };
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
    });
  } catch (err) {
    // Not about one run (nothing found yet), the database is unavailable, or the claim's
    // outcome is queued: the loop handles those as before.
    if (foundId === null || commitUnknown || isUnavailableError(err)) throw err;
    await isolateRun(pool, config, foundId, err, failedIds, skip);
    return true;
  }
  if (claimed === 'empty') return false;
  if (claimed === 'done') return true;
  const { run, payload, claimedAt } = claimed;

  // --- Between phases: re-check breaker (may have tripped after claim committed) ---
  let tripped: boolean;
  try {
    tripped = await isBreakerTripped(pool, run.toolName, config.circuitBreakerResetSecs);
  } catch (err) {
    // Fail closed: no call without a breaker check, whatever the reason it failed.
    // The run is executing under our claim and the connector was not called: record exactly that.
    await recordOrQueue(pool, config, catalog, queue, {
      kind: 'not_executed', runId: run.id, claimedAt,
      reason: ReasonCode.NOT_EXECUTED, error: 'circuit breaker could not be checked; connector not called',
    });
    if (isUnavailableError(err)) throw err;
    logger.error({ step: 'executor_breaker_check', runId: run.id, err },
      'executor: circuit breaker check failed; run recorded as not executed');
    return true;
  }
  if (tripped) {
    // Don't count this as a new connector error. Fail the run with BLOCKED_CIRCUIT_OPEN.
    await recordOrQueue(pool, config, catalog, queue, {
      kind: 'not_executed', runId: run.id, claimedAt,
      reason: ReasonCode.BLOCKED_CIRCUIT_OPEN, error: 'circuit breaker tripped after claim',
    });
    return true;
  }

  // --- Phase 2: call connector (no database connection is held) ---
  let result: ConnectorResult;
  try {
    result = await connector.call(run.toolName, payload);
  } catch (err) {
    // A connector must return, not throw. The call may have reached the service:
    // record it like a transient failure (a side-effecting call becomes outcome_unknown).
    logger.error({ step: 'executor_connector_threw', runId: run.id, err },
      'executor: the connector threw instead of returning a result; recorded as a transient failure');
    result = { ok: false, transient: true, message: 'connector error' };
  }

  // --- Phase 3: record outcome ---
  await recordOrQueue(pool, config, catalog, queue, { kind: 'result', run, claimedAt, result });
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
    logger.error({ runId: run.id, err: err }, 'executor: could not seal tool output; run stays executed without it');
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
    logger.error({ runId: run.id, err: err }, 'executor: could not store tool output; run stays executed without it');
  }
}
