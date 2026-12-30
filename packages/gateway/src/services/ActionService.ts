import { randomUUID, createHash } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '../config';
import { plain } from '../logging/serializeError';
import { logger } from '../logger';
import { isUnavailableError, withClient } from '../db/pool';
import { canonicalize, bindingHash } from '../audit/canonical';
import { encryptPayload, makeAad } from '../crypto/payload';
import { appendAuditEvent } from '../audit/writer';
import { redactPayload } from '../audit/redact';
import { TxAudit } from '../audit/TxAudit';
import { applyEventTx } from '../state-machine/repository';
import type { ToolCatalog } from '../tools/registry';
import { ReasonCode } from '../errors/codes';
import { TERMINAL_STATES, type State } from '../state-machine/machine';
import { loadRunView, reportRowMismatch, reportUnproven, VIEW_ROW_COLUMNS, type ViewRow } from '../audit/proof';
import type { PolicyFn } from '../policy/types';
import type { Clock } from '../clock';
import type { ProposeInput, ProposeResult } from './types';
import { PRE_CHECK_CAP, PRE_CHECK_WINDOW_MS, MISMATCH_CAP, MISMATCH_WINDOW_MS } from '../policy/limits';
import { coalesceNow, intervalSecs } from '../db/time';
import { postPendingRun } from '../connectors/slack/notify';
import { SafeMessageError } from '../logging/safeError';
import { idempotencyTag } from '../audit/tags';

export interface ActionService {
  propose(input: ProposeInput): Promise<ProposeResult>;
}

export function createActionService(
  pool: Pool,
  config: GatewayConfig,
  policy: PolicyFn,
  catalog: ToolCatalog,
  clock?: Clock,
): ActionService {
  return { propose: (input) => propose(pool, config, policy, catalog, clock, input) };
}

async function propose(
  pool: Pool,
  config: GatewayConfig,
  policy: PolicyFn,
  catalog: ToolCatalog,
  clock: Clock | undefined,
  input: ProposeInput,
): Promise<ProposeResult> {
  const { actorId, idempotencyKey, toolName, payload, advisorySignal } = input;

  // clockOverride: produced once from the injected test clock (null in production).
  // All temporal SQL uses COALESCE(clockOverride::timestamptz, clock_timestamp())
  // so production always derives time from the DB and tests can override.
  const clockOverride: Date | null = clock?.now() ?? null;

  const toolDef = catalog.lookup(toolName);
  if (!toolDef) {
    // tool_name is agent input: logged only when it is a plain name.
    logger.warn({ step: 'unknown_tool_blocked', actorId, toolName: plain(toolName) ?? '[not a plain name]' }, 'unknown tool blocked');
    return { kind: 'tool_not_found' };
  }

  let canonical: string;
  try {
    canonical = canonicalize(payload);
  } catch {
    return { kind: 'payload_invalid' };
  }
  if (Buffer.byteLength(canonical, 'utf8') > 262144) return { kind: 'payload_too_large' };

  const catalogVersion = config.catalogVersion ?? null;
  const hash = bindingHash(toolName, catalogVersion, payload);
  const aad = makeAad(actorId, idempotencyKey, toolName, catalogVersion);
  const { ciphertext: encrypted, keyId: payloadKeyId } = encryptPayload(config.payloadKeys, canonical, aad);
  const correlationId = randomUUID();

  // Cheap pre-INSERT flood guard: if this actor has more than PRE_CHECK_CAP runs of any
  // class in the last 10 minutes, reject with no writes — no run row, no audit event.
  // The in-transaction caps (grind, escalation, read rate cap) remain authoritative.
  // Uses DB time so instances with skewed JS clocks agree on the window boundary.
  const { rows: preCheckRows } = await pool.query<{ cnt: string }>(
    `SELECT COUNT(*) AS cnt FROM action_runs
     WHERE actor_id = $1
       AND created_at >= ${coalesceNow('$2')} - ${intervalSecs('$3')}`,
    [actorId, clockOverride, PRE_CHECK_WINDOW_MS / 1000],
  );
  if (Number(preCheckRows[0]!.cnt) > PRE_CHECK_CAP) {
    return { kind: 'rate_limited' };
  }

  return withClient(pool, async client => {
    try {
      await client.query('BEGIN');

      const quorumThreshold = toolDef.riskTier === 3 ? config.tier3ApprovalQuorum : 1;
      // The key is the agent's within (actor, key, idem_tag): the tag is an HMAC the database
      // login can't compute, so a row it inserts on this key doesn't take it (migration 028).
      // A run from before 028 ('legacy') still holds its key.
      const idemTag = idempotencyTag(config.redactionHmacKey, actorId, idempotencyKey);
      const { rows: legacy } = await client.query(
        `SELECT 1 FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2 AND idem_tag = 'legacy'`, [actorId, idempotencyKey]);
      if (legacy.length > 0) {
        return await handleIdempotentConflict(client, config, actorId, idempotencyKey, idemTag, payload, toolName, clockOverride, clock);
      }
      const { rows: inserted } = await client.query<{
        id: string; correlation_id: string; current_state: string;
        ttl_expires_at: Date; payload_hash: string;
      }>(
        `INSERT INTO action_runs
           (idempotency_key, correlation_id, tool_name, action_class, actor_id,
            payload_hash, payload_encrypted, payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, quorum_threshold, idem_tag)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'proposed', $9,
                 -- Millisecond precision so the TTL in the HMAC'd proposed event is exact.
                 date_trunc('milliseconds', ${coalesceNow('$10')} + ${intervalSecs('$11')}), $12, $13, $14)
         ON CONFLICT (actor_id, idempotency_key, idem_tag) DO NOTHING
         RETURNING id, correlation_id, current_state, ttl_expires_at, payload_hash`,
        [idempotencyKey, correlationId, toolName, toolDef.actionClass, actorId,
         hash, encrypted, payloadKeyId, toolDef.riskTier, clockOverride, config.defaultTtlSeconds, catalogVersion, quorumThreshold, idemTag],
      );

      if (inserted.length === 0) {
        // Reuse the same client — no second pool acquire while one client is held.
        return await handleIdempotentConflict(client, config, actorId, idempotencyKey, idemTag, payload, toolName, clockOverride, clock);
      }

      const run = inserted[0]!;
      const txAudit = new TxAudit(clock);

      // Collect 'proposed' event — will be flushed just before COMMIT.
      // The proposal binds every field the executor later relies on (correlation_id is
      // added by chainEvent): the run's TTL and quorum are proven from this HMAC'd event,
      // never trusted from the row alone (audit/proof.ts).
      txAudit.collect({
        actionRunId: run.id,
        correlationId: run.correlation_id,
        eventType: 'proposed',
        actorId,
        toolName,
        payloadHash: hash,
        payloadRedacted: redactPayload(payload, toolDef, config.redactionHmacKey),
        metadata: {
          idempotency_key: idempotencyKey,
          action_class: toolDef.actionClass,
          risk_tier: toolDef.riskTier,
          ...(catalogVersion !== null ? { catalog_version: catalogVersion } : {}),
          ttl_expires_at: run.ttl_expires_at.toISOString(),
          quorum_threshold: quorumThreshold,
        },
      });

      // Policy evaluation (advisory lock taken here) + state transition.
      // Audit events from applyEventTx are also collected via txAudit.
      const policyOutput = await policy({
        toolName,
        actionClass: toolDef.actionClass,
        riskTier: toolDef.riskTier,
        actorId,
        idempotencyKey,
        payload,
        advisorySignal,
        clockOverride,
      }, client);

      const result = await applyEventTx(
        client, run.id, policyOutput.event, config,
        { policy: policyOutput.verdicts },
        txAudit,
      );

      if (!result.ok) {
        await client.query('ROLLBACK');
        // txAudit collected events are discarded on ROLLBACK — no chain gap.
        return { kind: 'conflict', reason: result.reason };
      }

      // Flush all collected audit events just before COMMIT.
      // The chain-head FOR UPDATE lock is held only during this flush.
      await txAudit.flush(client, config.auditHmacKeys);
      await client.query('COMMIT');

      if (result.state === 'pending_approval') {
        if (config.slack) {
          const slackNotifyCfg = { botToken: config.slack.botToken, channelId: config.slack.notificationChannelId };
          postPendingRun(slackNotifyCfg, {
            correlationId: run.correlation_id,
            toolName,
            actorId,
            actionClass: toolDef.actionClass,
            ttlExpiresAt: run.ttl_expires_at,
          }, config.publicUiUrl).catch((err: unknown) => {
            logger.error({ err: err, correlationId: run.correlation_id }, 'slack: postPendingRun unexpected error');
          });
        }
        return { kind: 'pending_approval', correlationId: run.correlation_id, ttlExpiresAt: run.ttl_expires_at };
      }
      if (result.state === 'blocked') {
        return { kind: 'blocked', correlationId: run.correlation_id, reason: result.reason! };
      }
      return { kind: 'auto', state: result.state as State, correlationId: run.correlation_id };
    } catch (e) {
      try { await client.query('ROLLBACK'); } catch { /* ignore if already committed/rolled back */ }
      throw e;
    }
  });
}

// Namespace constant for advisory locks used by the idempotency mismatch cap.
// Two-int form: pg_advisory_xact_lock(classid, hashtext(actor_id)).
// Using a different classid from the policy engine prevents unintended serialisation.
// Exported so integration tests can take the same lock to verify serialisation.
export const IDEM_MISMATCH_LOCK_NS = 1229867329; // 0x494D4341 'IMCA'

/**
 * Called when ON CONFLICT DO NOTHING produced no row — the gateway already
 * recorded a run under this (actor_id, idempotency_key) — or when a run from
 * before migration 028 holds the key.
 *
 * Uses the SAME `client` throughout: after ROLLBACK the connection returns to
 * autocommit mode and we start a fresh BEGIN for the audit write.  This means
 * we never hold a pooled client while trying to acquire a second one, which
 * would deadlock a pool with max=1.
 */
async function handleIdempotentConflict(
  client: PoolClient,
  config: GatewayConfig,
  actorId: string,
  idempotencyKey: string,
  idemTag: string,
  payload: Record<string, unknown>,
  toolName: string,
  clockOverride: Date | null,
  clock: Clock | undefined,
): Promise<ProposeResult> {
  // The gateway's run under this key: tagged by this gateway, or from before migration 028.
  // Rows the database login inserted under the key (no tag, or another one) are not looked at.
  const { rows } = await client.query<ViewRow>(
    `SELECT ${VIEW_ROW_COLUMNS} FROM action_runs
      WHERE actor_id = $1 AND idempotency_key = $2 AND idem_tag IN ($3, 'legacy')
      ORDER BY idem_tag = 'legacy' DESC LIMIT 1`,
    [actorId, idempotencyKey, idemTag],
  );

  if (!rows[0]) {
    await client.query('ROLLBACK');
    throw new SafeMessageError('idempotency conflict but no existing row found');
  }

  // The run under this key must be one the gateway recorded: its proposal (by this
  // agent, under this key) proven from verified audit events. A run the database
  // login inserted to squat the key is refused (AUDIT_PROOF_FAILED), never replayed.
  // A genuine run commits its row and its proposed event together, so it is proven here.
  const proof = await loadRunView(client, config.auditHmacKeys, rows[0], 'idempotent_replay');
  if (!proof.ok || proof.value.proposal.actorId !== actorId || proof.value.proposal.idempotencyKey !== idempotencyKey) {
    await client.query('ROLLBACK');
    if (proof.ok) reportUnproven('idempotent_replay', rows[0], 'proposed_event', 'the proposed event names another agent or key');
    else reportUnproven('idempotent_replay', rows[0], proof.check, proof.detail);
    return { kind: 'idempotent_unverified' };
  }
  const view = proof.value;
  reportRowMismatch('idempotent_replay', rows[0], view.mismatches);
  const ex = {
    id: view.proposal.runId, correlation_id: view.proposal.correlationId, current_state: view.state,
    ttl_expires_at: view.proposal.ttlExpiresAt, payload_hash: view.proposal.payloadHash,
    tool_name: view.proposal.toolName, catalog_version: view.proposal.catalogVersion,
  };

  // Use the INCOMING toolName but the STORED catalog_version:
  //   - different tool_name or payload → mismatch (hashes differ)
  //   - catalog changed between proposal and retry → idempotent (hashes match)
  const hashForComparison = bindingHash(toolName, ex.catalog_version ?? null, payload);
  if (ex.payload_hash !== hashForComparison) {
    // Roll back the original transaction; client is now outside any transaction.
    await client.query('ROLLBACK');

    // Open a fresh transaction for the cap check + audit write.
    // Per-actor advisory lock serialises concurrent mismatches so the cap count
    // is accurate and exactly one idempotency_mismatch_capped event is written
    // per actor per MISMATCH_WINDOW_MS (no race between concurrent requests).
    await client.query('BEGIN');
    await client.query(
      `SELECT pg_advisory_xact_lock($1, hashtext($2))`,
      [IDEM_MISMATCH_LOCK_NS, actorId],
    );

    // Count mismatch events for this actor in the current window (inside lock).
    const { rows: capRows } = await client.query<{ cnt: string }>(
      `SELECT COUNT(*) AS cnt FROM audit_events
       WHERE actor_id = $1 AND event_type = 'idempotency_mismatch'
         AND created_at >= ${coalesceNow('$2')} - ${intervalSecs('$3')}`,
      [actorId, clockOverride, MISMATCH_WINDOW_MS / 1000],
    );

    if (Number(capRows[0]!.cnt) >= MISMATCH_CAP) {
      // Check if a capped event was already written in this window.
      const { rows: cappedRows } = await client.query<{ cnt: string }>(
        `SELECT COUNT(*) AS cnt FROM audit_events
         WHERE actor_id = $1 AND event_type = 'idempotency_mismatch_capped'
           AND created_at >= ${coalesceNow('$2')} - ${intervalSecs('$3')}`,
        [actorId, clockOverride, MISMATCH_WINDOW_MS / 1000],
      );
      if (Number(cappedRows[0]!.cnt) === 0) {
        try {
          await appendAuditEvent(client, {
            actionRunId: ex.id,
            correlationId: ex.correlation_id,
            eventType: 'idempotency_mismatch_capped',
            actorId,
            toolName: ex.tool_name,
            payloadHash: ex.payload_hash,
            metadata: { reason: ReasonCode.IDEMPOTENCY_MISMATCH_CAP },
          }, config.auditHmacKeys, clock);
        } catch (auditErr) {
          // Database gone: answer 503 so the agent retries and the event is written then.
          if (isUnavailableError(auditErr)) throw auditErr;
          logger.error({ err: auditErr }, 'idempotency_mismatch_capped audit write failed');
        }
      }
      await client.query('COMMIT');
      return { kind: 'idempotent_mismatch_capped' };
    }

    // Below cap: structured log line + write mismatch event.
    const keyFingerprint = createHash('sha256').update(idempotencyKey).digest('hex').slice(0, 8);
    logger.warn({ step: 'idempotency_mismatch', actor: actorId, keyFingerprint });

    try {
      await appendAuditEvent(client, {
        actionRunId: ex.id,
        correlationId: ex.correlation_id,
        eventType: 'idempotency_mismatch',
        actorId,
        toolName: ex.tool_name,
        payloadHash: ex.payload_hash,
        metadata: {
          reason: ReasonCode.IDEMPOTENCY_KEY_PAYLOAD_MISMATCH,
          attempted_hash: hashForComparison,
        },
      }, config.auditHmacKeys, clock);
      await client.query('COMMIT');
    } catch (auditErr) {
      // Database gone: answer 503 so the agent retries and the event is written then.
      if (isUnavailableError(auditErr)) throw auditErr;
      logger.error({ err: auditErr }, 'idempotency_mismatch audit write failed');
      try { await client.query('ROLLBACK'); } catch { /* ignore */ }
    }

    return { kind: 'idempotent_mismatch' };
  }

  await client.query('COMMIT');

  if (TERMINAL_STATES.has(ex.current_state) || ex.ttl_expires_at === null) {
    return { kind: 'idempotent', status: ex.current_state, correlationId: ex.correlation_id };
  }
  return { kind: 'idempotent', status: ex.current_state, correlationId: ex.correlation_id, ttlExpiresAt: ex.ttl_expires_at };
}
