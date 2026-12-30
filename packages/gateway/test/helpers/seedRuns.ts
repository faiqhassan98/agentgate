/**
 * Test-only: seeds runs the way the gateway creates them, so they pass the
 * migration 026 insert guard and the executor's proof from the audit chain.
 *
 * The row is inserted as a fresh 'proposed' run, its 'proposed' event is
 * written with the audit key (binding correlation_id, TTL and quorum
 * threshold), and every later state is reached through the state machine
 * (applyEventTx), which writes the genuine transition events. Nothing here
 * bypasses a trigger.
 *
 * For tests of other database rules that need a row in a state no genuine
 * path produces (e.g. a past retention date), see insertRawRun.
 */
import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type { KeyRing } from '@gateway/config';
import type { Clock } from '@gateway/clock';
import { appendAuditEvent } from '@gateway/audit/writer';
import { bindingHash, resultHash } from '@gateway/audit/canonical';
import { encryptPayload, makeAad } from '@gateway/crypto/payload';
import { applyEventTx } from '@gateway/state-machine/repository';
import { ReasonCode } from '@gateway/errors/codes';
import type { RepositoryEvent, State } from '@gateway/state-machine/machine';

export interface SeedConfig {
  auditHmacKeys: KeyRing<string>;
  payloadKeys: KeyRing<Buffer>;
  retentionDays: number;
}

export interface SeedRunOpts {
  state: State;
  toolName?: string;
  actionClass?: 'read' | 'write' | 'destructive';
  riskTier?: number;
  actorId?: string;
  idempotencyKey?: string;
  payload?: Record<string, unknown>;
  catalogVersion?: string | null;
  /** Override the binding hash (e.g. a hash that doesn't match the payload). */
  payloadHash?: string;
  /** Absolute TTL, or seconds from now (default 300; -1 for 'expired'). */
  ttlAt?: Date;
  ttlSeconds?: number;
  quorumThreshold?: number;
  /** The approver for 'approved' / 'rejected' (and the runs that pass through approval). */
  approvedBy?: string;
  /** Leave out the stored ciphertext (payload_encrypted NULL). */
  noCiphertext?: boolean;
  /** Clock for the audit events (default: database time). */
  clock?: Clock;
  /** For 'executed' / 'failed' / 'outcome_unknown': go through an approval rather than a policy auto-allow. */
  viaApproval?: boolean;
}

export interface SeededRun {
  id: string;
  correlationId: string;
  hash: string;
  idempotencyKey: string;
  ciphertext: Buffer | null;
  payloadKeyId: string;
}

const ESCALATE: RepositoryEvent = { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION };
const ALLOW: RepositoryEvent = { type: 'policy_allow' };

/** The state-machine events that take a fresh proposal to `state`. */
function pathTo(state: State, approver: string, hash: string, viaApproval: boolean): Array<{ ev: RepositoryEvent; meta?: Record<string, unknown> }> {
  const policy = (outcome: string) => ({ policy: [{ rule: 'seed', outcome }] });
  const toExecuting = viaApproval
    ? [{ ev: ESCALATE, meta: policy('escalate') }, { ev: { type: 'approve', approverId: approver, payloadHash: hash } as RepositoryEvent }, { ev: { type: 'start_execution', payloadHash: hash } as RepositoryEvent }]
    : [{ ev: ALLOW, meta: policy('allow') }];
  switch (state) {
    case 'proposed': return [];
    case 'pending_approval': return [{ ev: ESCALATE, meta: policy('escalate') }];
    case 'approved': return [{ ev: ESCALATE, meta: policy('escalate') }, { ev: { type: 'approve', approverId: approver, payloadHash: hash } }];
    case 'rejected': return [{ ev: ESCALATE, meta: policy('escalate') }, { ev: { type: 'reject', approverId: approver } }];
    case 'expired': return [{ ev: ESCALATE, meta: policy('escalate') }, { ev: { type: 'expire' } }];
    case 'blocked': return [{ ev: { type: 'policy_block', reason: ReasonCode.BLOCKED_DESTRUCTIVE }, meta: policy('block') }];
    case 'executing': return toExecuting;
    case 'executed': return [...toExecuting, { ev: { type: 'execution_succeeded' } }];
    case 'failed': return [...toExecuting, { ev: { type: 'execution_failed', error: 'seeded failure' } }];
    case 'outcome_unknown': return [...toExecuting, { ev: { type: 'mark_stale' } }];
  }
}

/** Seeds one run in `opts.state`, inside the caller's transaction. */
export async function seedRunTx(c: PoolClient, config: SeedConfig, opts: SeedRunOpts): Promise<SeededRun> {
  const toolName = opts.toolName ?? 'test_write';
  const actionClass = opts.actionClass ?? 'write';
  const riskTier = opts.riskTier ?? (actionClass === 'read' ? 1 : actionClass === 'write' ? 2 : 3);
  const actorId = opts.actorId ?? 'seed-agent';
  const idem = opts.idempotencyKey ?? `seed-${randomUUID()}`;
  const payload = opts.payload ?? {};
  const catalogVersion = opts.catalogVersion ?? null;
  const hash = opts.payloadHash ?? bindingHash(toolName, catalogVersion, payload);
  const quorumThreshold = opts.quorumThreshold ?? 1;
  const approver = opts.approvedBy ?? 'seed-approver';
  const sealed = opts.noCiphertext
    ? null
    : encryptPayload(config.payloadKeys, JSON.stringify(payload), makeAad(actorId, idem, toolName, catalogVersion));

  const ttlSql = opts.ttlAt
    ? `date_trunc('milliseconds', $11::timestamptz)`
    : `date_trunc('milliseconds', clock_timestamp() + make_interval(secs => $11::integer))`;
  const { rows } = await c.query<{ id: string; correlation_id: string; ttl_expires_at: Date }>(
    `INSERT INTO action_runs
       (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, payload_encrypted,
        payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, quorum_threshold)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'proposed', $9, ${ttlSql}, $10, $12)
     RETURNING id, correlation_id, ttl_expires_at`,
    [idem, randomUUID(), toolName, actionClass, actorId, hash, sealed?.ciphertext ?? null,
      sealed?.keyId ?? config.payloadKeys.activeKeyId, riskTier, catalogVersion,
      opts.ttlAt ?? opts.ttlSeconds ?? (opts.state === 'expired' ? -1 : 300), quorumThreshold],
  );
  const run = rows[0]!;
  await appendAuditEvent(c, {
    actionRunId: run.id, correlationId: run.correlation_id, eventType: 'proposed', actorId, toolName, payloadHash: hash,
    metadata: {
      idempotency_key: idem, action_class: actionClass, risk_tier: riskTier,
      ...(catalogVersion !== null ? { catalog_version: catalogVersion } : {}),
      ttl_expires_at: run.ttl_expires_at.toISOString(), quorum_threshold: quorumThreshold,
    },
  }, config.auditHmacKeys, opts.clock);

  for (const step of pathTo(opts.state, approver, hash, opts.viaApproval ?? false)) {
    const r = await applyEventTx(c, run.id, step.ev, config, step.meta, undefined, opts.clock);
    if (!r.ok) throw new Error(`seedRun: ${step.ev.type} failed (${r.reason})`);
  }
  const { rows: st } = await c.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE id = $1', [run.id]);
  if (st[0]?.current_state !== opts.state) throw new Error(`seedRun: ended in ${st[0]?.current_state}, wanted ${opts.state}`);
  return {
    id: run.id, correlationId: run.correlation_id, hash, idempotencyKey: idem,
    ciphertext: sealed?.ciphertext ?? null, payloadKeyId: sealed?.keyId ?? config.payloadKeys.activeKeyId,
  };
}

/** Seeds one run in `opts.state`, in its own transaction. */
export async function seedRun(pool: Pool, config: SeedConfig, opts: SeedRunOpts): Promise<SeededRun> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const r = await seedRunTx(c, config, opts);
    await c.query('COMMIT');
    return r;
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

/**
 * Takes an approved (or executing) run through execution as the executor records it
 * (start_execution if approved, then execution_succeeded carrying the stored result's
 * hash, then the result itself), in one transaction. Since Stage 2 the read
 * paths take a run's state from its audit events, so a state set with a bare
 * UPDATE is not one the gateway reports.
 */
export async function executeRun(pool: Pool, config: SeedConfig, correlationId: string, result: unknown = {}): Promise<void> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const { rows } = await c.query<{ id: string; payload_hash: string; current_state: string }>(
      'SELECT id, payload_hash, current_state FROM action_runs WHERE correlation_id = $1', [correlationId]);
    if (!rows[0]) throw new Error('executeRun: no such run');
    const { id: runId, payload_hash: payloadHash } = rows[0];
    if (rows[0].current_state === 'approved') {
      const start = await applyEventTx(c, runId, { type: 'start_execution', payloadHash }, config);
      if (!start.ok) throw new Error(`executeRun: start_execution failed (${start.reason})`);
    }
    const hash = resultHash(result);
    const done = await applyEventTx(c, runId, { type: 'execution_succeeded' }, config,
      { source: 'executor', ...(hash !== null ? { result_hash: hash } : {}) });
    if (!done.ok) throw new Error(`executeRun: execution_succeeded failed (${done.reason})`);
    await c.query('UPDATE action_runs SET execution_result = $1 WHERE id = $2', [JSON.stringify(result), runId]);
    await c.query('COMMIT');
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

/**
 * Superuser only: inserts a row exactly as given, past every trigger
 * (session_replication_role = replica). No audit events. For tests of rules
 * that don't involve the audit chain (sweeper timing, retention, purge), where
 * the row needs values no genuine path produces, such as a past retention date.
 * Returns the row's id and correlation_id.
 */
export async function insertRawRun(admin: Pool, sql: string, params: unknown[]): Promise<{ id: string; correlation_id: string }> {
  const c = await admin.connect();
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL session_replication_role = replica');
    const { rows } = await c.query<{ id: string; correlation_id: string }>(sql, params);
    await c.query('COMMIT');
    return rows[0]!;
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}
