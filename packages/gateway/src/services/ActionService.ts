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
import { checkProposals, locateProposals, processVerdicts, ProposalVerdicts, type RunRef } from '../audit/proposals';
import type { PolicyFn } from '../policy/types';
import type { Clock } from '../clock';
import type { ProposeInput, ProposeResult } from './types';
import { PRE_CHECK_CAP, PRE_CHECK_WINDOW_MS, MISMATCH_CAP, MISMATCH_WINDOW_MS } from '../policy/limits';
import { coalesceNow, intervalSecs, windowStart } from '../db/time';
import { postPendingRun } from '../connectors/slack/notify';
import { idempotencyTag } from '../audit/tags';
import { orderedScan } from '../db/orderedScan';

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
  // The count stops at the number that refuses, and reads only the window (windowStart).
  const { rows: preCheckRows } = await pool.query<{ cnt: string }>(
    `SELECT COUNT(*) AS cnt FROM (
       SELECT FROM action_runs
        WHERE actor_id = $1
          AND created_at >= ${windowStart('$2', '$3')}
        ORDER BY created_at DESC LIMIT ${PRE_CHECK_CAP + 1}) w`,
    [actorId, clockOverride, PRE_CHECK_WINDOW_MS / 1000],
  );
  if (Number(preCheckRows[0]!.cnt) > PRE_CHECK_CAP) {
    return { kind: 'rate_limited' };
  }

  return withClient(pool, async client => {
    try {
      await client.query('BEGIN');

      const quorumThreshold = toolDef.riskTier === 3 ? config.tier3ApprovalQuorum : 1;
      // One request per (actor, key) at a time, on every instance: the second one waits and
      // then finds the first one's run. Without this, instances with different
      // REDACTION_HMAC_KEYs (different idem_tags) could both insert.
      await client.query('SELECT pg_advisory_xact_lock($1, hashtext($2))', [IDEM_KEY_LOCK_NS, idemLockKey(actorId, idempotencyKey)]);
      // The agent's earlier run under this key, proven by its verified 'proposed' event: this
      // doesn't depend on any key staying unchanged (the audit key ids are registered,
      // migration 029). Rows and events the database login added under the key don't count.
      const earlier = await findProposedRun(client, config, actorId, idempotencyKey);
      if (earlier === 'key_missing') {
        await client.query('ROLLBACK');
        return { kind: 'idempotent_unverified' };
      }
      if (earlier !== null) {
        return await handleIdempotentConflict(client, config, earlier, actorId, idempotencyKey, payload, toolName, clockOverride, clock);
      }
      // The tag stays for uniqueness (a second insert with the same tag fails in the database):
      // an HMAC the database login can't compute, so its rows under the key never take it.
      const idemTag = idempotencyTag(config.redactionHmacKey, actorId, idempotencyKey);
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
        // A row with this gateway's tag but no verified proposal: not written by a gateway
        // (it writes both in one transaction, and we hold the key's lock). Refused, never replayed.
        await client.query('ROLLBACK');
        logger.error({ step: 'idempotency_tag_taken', security: true, actorId },
          'a run row with this idempotency key and the gateway\'s tag has no verified proposed event; refused (AUDIT_PROOF_FAILED)');
        return { kind: 'idempotent_unverified' };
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
/** Advisory lock namespace for one (actor, idempotency key): pg_advisory_xact_lock(NS, hashtext(idemLockKey)). */
export const IDEM_KEY_LOCK_NS = 1229867339; // 0x494D434B 'IMCK'

/** The lock key text of (actor, key): length-prefixed, so no two pairs give the same text. */
export function idemLockKey(actorId: string, idempotencyKey: string): string {
  return `${actorId.length}:${actorId}:${idempotencyKey}`;
}

/** More run rows than this under one (actor, key): only the database login writes so many. A genuine pair has one. */
const PAIR_FEW = 100;
/** Rows read per query when there are more. */
const PAIR_PAGE = 1000;

/**
 * Rows this lookup found not to be the gateway's, per process. Apart from processVerdicts:
 * there, a run whose audit key is missing from this ring counts as junk too, and here that
 * must refuse the request.
 */
const junkUnderPair = new ProposalVerdicts();

/** What findProposedRun remembers between calls. */
export interface PairVerdicts { genuine: ProposalVerdicts; junk: ProposalVerdicts }

/**
 * The run the gateway recorded under (actor, key). The rows under the pair only say where
 * to look: a row counts if the run's first 'proposed' event verifies (checkProposals). Junk
 * events under the pair are never read, whether or not they name a run; a junk row costs one
 * check per process until recover-runs removes it. A run deleted by retention frees its key.
 *
 * This finds what a walk of the events would: an event only counts while its run's row
 * exists, a row's id, actor and key can't change, and the login can't delete a genuine row
 * before its retention ends. It doesn't depend on any key staying unchanged: the tag is only
 * a short cut when there are more than PAIR_FEW rows.
 *
 * 'key_missing': a row's first 'proposed' event, older than any that verifies, names an audit
 * key id that is registered (migration 029) but not in this instance's ring (an instance
 * started before a rotation registered it). It can't be checked here, so the request is
 * refused rather than risk a second run. A key id that was never registered is junk.
 *
 * `client` must be in a transaction that holds the pair's advisory lock: no gateway then
 * adds a run under the pair meanwhile.
 */
export async function findProposedRun(
  client: PoolClient, config: GatewayConfig, actorId: string, idempotencyKey: string,
  known: PairVerdicts = { genuine: processVerdicts, junk: junkUnderPair },
): Promise<ViewRow | null | 'key_missing'> {
  const missing = new Set<string>();
  const oldest = (rows: RunRef[]) => oldestRun(client, config, rows, known, missing);
  const pair = [actorId, idempotencyKey];

  // The order is the index's (action_runs_idempotency), so no other one is read, whatever the statistics say.
  const { rows: few } = await orderedScan<RunRef>(client,
    `SELECT id, correlation_id FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2
      ORDER BY idem_tag LIMIT ${PAIR_FEW + 1}`, pair);
  if (few.length <= PAIR_FEW) {
    const run = await oldest(few);
    if (run) return run;
  } else {
    // This gateway's own row first, then all of them.
    const { rows: tagged } = await client.query<RunRef>(
      'SELECT id, correlation_id FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2 AND idem_tag = $3',
      [...pair, idempotencyTag(config.redactionHmacKey, actorId, idempotencyKey)]);
    const own = await oldest(tagged);
    if (own) return own;
    // A cursor, because rows with no tag have no order to page by. An error ends it with the caller's transaction.
    await client.query('DECLARE pair_rows NO SCROLL CURSOR FOR SELECT id, correlation_id FROM action_runs WHERE actor_id = $1 AND idempotency_key = $2', pair);
    for (let more = true; more;) {
      const { rows } = await client.query<RunRef>(`FETCH ${PAIR_PAGE} FROM pair_rows`);
      const run = await oldest(rows);
      more = rows.length === PAIR_PAGE && run === null;
      if (!more) await client.query('CLOSE pair_rows');
      if (run) return run;
    }
  }
  if (missing.size === 0) return null;
  logger.error({ step: 'audit_key_missing', keyIds: [...missing] },
    'an audit key id registered in the database is not in this instance\'s AUDIT_HMAC_KEYS; idempotent request refused. Restart the instance with the full ring');
  return 'key_missing';
}

/**
 * Of `rows`, the run the gateway proposed first. Null if there is none, or if an older one
 * may be genuine but can't be checked: its audit key id (registered, not in the ring) is then
 * added to `missing`. (The gateway writes one run per pair. Versions before migration 029
 * could write two, if REDACTION_HMAC_KEY changed.)
 */
async function oldestRun(
  client: PoolClient, config: GatewayConfig, rows: readonly RunRef[], known: PairVerdicts, missing: Set<string>,
): Promise<ViewRow | null> {
  const candidates = rows.filter(r => known.genuine.get(r) === true);
  const todo = rows.filter(r => known.genuine.get(r) !== true && known.junk.get(r) === undefined);
  const otherKey = new Map<string, string>();
  if (todo.length > 0) {
    const { verdict } = await checkProposals(client, config.auditHmacKeys, todo, {
      site: 'idempotent_replay',
      verdicts: new ProposalVerdicts(2 * PAIR_PAGE),
      onJunk: (id, first) => { if (first !== null && !config.auditHmacKeys.keys.has(first.keyId)) otherKey.set(id, first.keyId); },
    });
    const registered = new Set<string>();
    if (otherKey.size > 0) {
      const { rows: reg } = await client.query<{ key_id: string }>(
        'SELECT key_id FROM audit_key_registry WHERE key_id = ANY($1::text[])', [[...new Set(otherKey.values())]]);
      for (const r of reg) registered.add(r.key_id);
    }
    for (const r of todo) {
      if (verdict.get(r.id) === true) { known.genuine.set(r, true); candidates.push(r); }
      else if (registered.has(otherKey.get(r.id) ?? '')) candidates.push(r); // not remembered: it isn't known to be junk
      else { known.junk.set(r, false); otherKey.delete(r.id); }
    }
  }
  if (candidates.length > 1) {
    const at = await locateProposals(client, candidates, { verdicts: new ProposalVerdicts(2) });
    candidates.sort((a, b) => at.get(a.id)!.seq - at.get(b.id)!.seq);
  }
  for (const r of candidates) {
    const kid = otherKey.get(r.id);
    if (kid !== undefined) { missing.add(kid); return null; }
    const { rows: [row] } = await client.query<ViewRow>(`SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = $1`, [r.id]);
    if (row) return row; // none: retention deleted it just now
  }
  return null;
}

/**
 * Called when the agent already has a run under (actor_id, idempotency_key):
 * `row` is the run findProposedRun found.
 *
 * Uses the SAME `client` throughout: after ROLLBACK the connection returns to
 * autocommit mode and we start a fresh BEGIN for the audit write.  This means
 * we never hold a pooled client while trying to acquire a second one, which
 * would deadlock a pool with max=1.
 */
async function handleIdempotentConflict(
  client: PoolClient,
  config: GatewayConfig,
  row: ViewRow,
  actorId: string,
  idempotencyKey: string,
  payload: Record<string, unknown>,
  toolName: string,
  clockOverride: Date | null,
  clock: Clock | undefined,
): Promise<ProposeResult> {
  // The run under this key must be one the gateway recorded: its proposal (by this
  // agent, under this key) proven from verified audit events. A run the database
  // login inserted to squat the key is refused (AUDIT_PROOF_FAILED), never replayed.
  // A genuine run commits its row and its proposed event together, so it is proven here.
  const proof = await loadRunView(client, config.auditHmacKeys, row, 'idempotent_replay');
  if (!proof.ok || proof.value.proposal.actorId !== actorId || proof.value.proposal.idempotencyKey !== idempotencyKey) {
    await client.query('ROLLBACK');
    if (proof.ok) reportUnproven('idempotent_replay', row, 'proposed_event', 'the proposed event names another agent or key');
    else reportUnproven('idempotent_replay', row, proof.check, proof.detail);
    return { kind: 'idempotent_unverified' };
  }
  const view = proof.value;
  reportRowMismatch('idempotent_replay', row, view.mismatches);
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
      `SELECT COUNT(*) AS cnt FROM (
         SELECT FROM audit_events
          WHERE actor_id = $1 AND event_type = 'idempotency_mismatch'
            AND created_at >= ${windowStart('$2', '$3')}
          ORDER BY created_at DESC LIMIT ${MISMATCH_CAP}) w`,
      [actorId, clockOverride, MISMATCH_WINDOW_MS / 1000],
    );

    if (Number(capRows[0]!.cnt) >= MISMATCH_CAP) {
      // Check if a capped event was already written in this window.
      const { rows: cappedRows } = await client.query<{ cnt: string }>(
        `SELECT COUNT(*) AS cnt FROM (
           SELECT FROM audit_events
            WHERE actor_id = $1 AND event_type = 'idempotency_mismatch_capped'
              AND created_at >= ${windowStart('$2', '$3')}
            ORDER BY created_at DESC LIMIT 1) w`,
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
