/**
 * Test-only seeding for receipt repair tests: genuine decisions written the way
 * the gateway writes them (with its keys and code), receipt gaps, and the
 * attacks repair must refuse.
 *
 * Access levels used by the attacks, from weakest:
 *  - app:   the agentgate_app role only (what the gateway itself connects as).
 *  - owner: someone who can get past the table triggers (table owner or
 *           superuser: here, session_replication_role = replica) but holds no key.
 *  - key:   holds the audit HMAC key (or runs the gateway's own code): can write
 *           events that verify. Repair can't tell those from real ones; the
 *           tests at this level only show the extra checks hold.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig } from '@gateway/config';
import type { Clock } from '@gateway/clock';
import { appendAuditEvent } from '@gateway/audit/writer';
import { applyEventTx } from '@gateway/state-machine/repository';
import { ReasonCode } from '@gateway/errors/codes';
import { bindingHash } from '@gateway/audit/canonical';
import { encryptPayload, makeAad } from '@gateway/crypto/payload';
import { createApprovalService } from '@gateway/services/ApprovalService';
import type { ApprovalReceipt } from '@gateway/receipt/types';

/** A clock this many minutes in the past (decisions older than repair's minimum age). */
export const ago = (minutes: number): Clock => ({ now: () => new Date(Date.now() - minutes * 60_000) });

export const CATALOG_VERSION = 'cat-v1';
export const AGENT = 'agent-seed';

export async function tx<T>(pool: Pool, fn: (c: PoolClient) => Promise<T>, opts: { bypassTriggers?: boolean } = {}): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    if (opts.bypassTriggers) await c.query('SET LOCAL session_replication_role = replica');
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

/** An identity and its identity_created event, as manage-identity writes them (admin = superuser). */
export async function createIdentity(
  admin: Pool, config: GatewayConfig, id: string, role: 'agent' | 'approver' = 'approver', tokenHash: Buffer = randomBytes(32),
): Promise<void> {
  await tx(admin, async c => {
    await c.query('INSERT INTO identities (id, role, token_hash) VALUES ($1, $2, $3)', [id, role, tokenHash]);
    await appendAuditEvent(c, {
      actionRunId: null, eventType: 'identity_created', actorId: id, toolName: 'manage-identity',
      payloadHash: '0'.repeat(64), metadata: { identity_id: id, role, by: 'test' },
    }, config.auditHmacKeys);
  });
}

export async function disableIdentity(admin: Pool, config: GatewayConfig, id: string): Promise<void> {
  await tx(admin, async c => {
    await c.query('UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1', [id]);
    await appendAuditEvent(c, {
      actionRunId: null, eventType: 'identity_disabled', actorId: id, toolName: 'manage-identity',
      payloadHash: '0'.repeat(64), metadata: { identity_id: id, role: 'approver', by: 'test' },
    }, config.auditHmacKeys);
  });
}

export interface SeededRun {
  id: string;
  correlationId: string;
  hash: string;
  ciphertext: Buffer;
}

/**
 * A pending run as ActionService writes it: the row inserted as 'proposed', its
 * 'proposed' event (binding correlation_id, TTL and quorum threshold), and the
 * policy escalation to pending_approval through the state machine.
 */
export async function seedProposal(app: Pool, config: GatewayConfig, opts: {
  actor?: string; riskTier?: 1 | 2 | 3; quorumThreshold?: number; at?: Clock;
} = {}): Promise<SeededRun & { idem: string }> {
  const tool = 'create_pull_request';
  const actor = opts.actor ?? AGENT;
  const idem = `seed-${randomUUID()}`;
  const payload = { owner: 'octo', repo: 'ok', title: idem };
  const hash = bindingHash(tool, CATALOG_VERSION, payload);
  const { ciphertext, keyId } = encryptPayload(config.payloadKeys, JSON.stringify(payload), makeAad(actor, idem, tool, CATALOG_VERSION));
  const riskTier = opts.riskTier ?? (opts.quorumThreshold && opts.quorumThreshold > 1 ? 3 : 2);
  const quorumThreshold = opts.quorumThreshold ?? 1;
  const at = opts.at ?? ago(40);
  return tx(app, async c => {
    const { rows } = await c.query<{ id: string; correlation_id: string; ttl_expires_at: Date }>(
      `INSERT INTO action_runs
         (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, payload_encrypted,
          payload_key_id, current_state, risk_tier, ttl_expires_at, catalog_version, quorum_threshold)
       VALUES ($1, $2, $3, 'write', $4, $5, $6, $7, 'proposed', $8,
               date_trunc('milliseconds', clock_timestamp() + interval '1 hour'), $9, $10)
       RETURNING id, correlation_id, ttl_expires_at`,
      [idem, randomUUID(), tool, actor, hash, ciphertext, keyId, riskTier, CATALOG_VERSION, quorumThreshold],
    );
    const run = rows[0]!;
    await appendAuditEvent(c, {
      actionRunId: run.id, correlationId: run.correlation_id, eventType: 'proposed', actorId: actor, toolName: tool, payloadHash: hash,
      metadata: {
        idempotency_key: idem, action_class: 'write', risk_tier: riskTier, catalog_version: CATALOG_VERSION,
        ttl_expires_at: run.ttl_expires_at.toISOString(), quorum_threshold: quorumThreshold,
      },
    }, config.auditHmacKeys, at);
    const esc = await applyEventTx(c, run.id, { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION }, config,
      { policy: [{ rule: 'seed', outcome: 'escalate' }] }, undefined, at);
    if (!esc.ok) throw new Error(`seedProposal: ${esc.reason}`);
    return { id: run.id, correlationId: run.correlation_id, hash, ciphertext, idem };
  });
}

/** Approve (every approver in turn: a quorum) or reject, through ApprovalService at a given time. */
export async function decide(app: Pool, config: GatewayConfig, run: SeededRun, kind: 'approve' | 'reject', approvers: string[], at: Clock = ago(30)): Promise<void> {
  const svc = createApprovalService(app, config, at);
  for (const approverId of approvers) {
    const r = kind === 'approve'
      ? await svc.approve({ approverId, correlationId: run.correlationId, bindingHash: run.hash })
      : await svc.reject({ approverId, correlationId: run.correlationId });
    if (!['approved', 'vote_recorded', 'rejected'].includes(r.kind)) throw new Error(`decide: ${r.kind}`);
  }
}

export interface StoredRow { correlation_id: string; decision: string; receipt_json: ApprovalReceipt; signature: string; key_id: string }

export async function receiptOf(pool: Pool, correlationId: string): Promise<StoredRow | undefined> {
  const { rows } = await pool.query<StoredRow>(
    'SELECT correlation_id, decision, receipt_json, signature, key_id FROM approval_receipts WHERE correlation_id = $1',
    [correlationId]);
  return rows[0];
}

export async function waitReceipt(pool: Pool, correlationId: string): Promise<StoredRow> {
  for (let i = 0; i < 200; i++) {
    const r = await receiptOf(pool, correlationId);
    if (r) return r;
    await new Promise(res => setTimeout(res, 50));
  }
  throw new Error('receipt never written');
}

/** The gap repair exists for: the normal receipt is removed (superuser; rows are immutable to everyone else). */
export async function dropReceipt(admin: Pool, correlationId: string): Promise<void> {
  await tx(admin, c => c.query('DELETE FROM approval_receipts WHERE correlation_id = $1', [correlationId]), { bypassTriggers: true });
}

/** Waits for the normal receipt, then removes it. Returns the receipt the normal path wrote. */
export async function makeGap(admin: Pool, run: SeededRun): Promise<StoredRow> {
  const normal = await waitReceipt(admin, run.correlationId);
  await dropReceipt(admin, run.correlationId);
  return normal;
}

// ── Attacks ──────────────────────────────────────────────────────────────────

/**
 * app: inserts an audit_events row with whatever values, at the head + 1. The
 * database accepts it only there, with prev_event_hash = the head hash, and
 * moves the head to it (migration 026, append discipline): a prevHash other
 * than the head hash is refused.
 */
export async function insertRawEvent(app: Pool, ev: {
  runId: string | null; type: string; actor: string; tool: string; payloadHash: string;
  metadata: unknown; eventHash?: string; prevHash?: string; keyId?: string; createdAt?: Date;
}): Promise<number> {
  return tx(app, async c => {
    // Before migration 026 (tests of the upgrade) the head is locked and moved by hand, as the writer did then.
    const { rows: fn } = await c.query<{ ok: boolean }>(`SELECT to_regprocedure('public.audit_lock_head()') IS NOT NULL AS ok`);
    const pre026 = !fn[0]!.ok;
    const { rows } = await c.query<{ seq_no: string; event_hash: string }>(pre026
      ? 'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE'
      : 'SELECT seq_no, event_hash FROM audit_lock_head()');
    const seq = Number(rows[0]!.seq_no) + 1;
    const hash = ev.eventHash ?? 'f'.repeat(64);
    await c.query(
      `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
         payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
       VALUES ($1, $2, $3, $4, $5, $6, NULL, $7::jsonb, $8, $9, $10, $11, 1)`,
      [seq, ev.runId, ev.type, ev.actor, ev.tool, ev.payloadHash, JSON.stringify(ev.metadata),
        ev.prevHash ?? rows[0]!.event_hash, hash, ev.keyId ?? 'k1', ev.createdAt ?? new Date(Date.now() - 2 * 3600_000)],
    );
    if (pre026) await c.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1', [seq, hash]);
    return seq;
  });
}

/**
 * app: a run decided without any decision event. The role can no longer insert a
 * run in a decided state (migration 026), so this takes a genuine pending run and
 * moves the row to 'approved' (or 'rejected') with plain UPDATEs, which the triggers allow.
 */
export async function insertDecidedRun(app: Pool, config: GatewayConfig, opts: { approver: string; state?: 'approved' | 'executed' | 'rejected'; actor?: string }): Promise<{ id: string; correlationId: string; hash: string; idem: string }> {
  const run = await seedProposal(app, config, opts.actor ? { actor: opts.actor } : {});
  const state = opts.state ?? 'executed';
  if (state === 'rejected') {
    await app.query(`UPDATE action_runs SET current_state = 'rejected' WHERE id = $1`, [run.id]);
  } else {
    await app.query(`UPDATE action_runs SET current_state = 'approved', approved_by = $2 WHERE id = $1`, [run.id, opts.approver]);
    if (state === 'executed') {
      await app.query(`UPDATE action_runs SET current_state = 'executing' WHERE id = $1`, [run.id]);
      await app.query(`UPDATE action_runs SET current_state = 'executed' WHERE id = $1`, [run.id]);
    }
  }
  return { id: run.id, correlationId: run.correlationId, hash: run.hash, idem: run.idem };
}

/** owner: changes run columns the triggers protect. */
export async function tamperRun(admin: Pool, runId: string, set: Record<string, unknown>): Promise<void> {
  const cols = Object.keys(set);
  await tx(admin, c => c.query(
    `UPDATE action_runs SET ${cols.map((k, i) => `${k} = $${i + 2}`).join(', ')} WHERE id = $1`,
    [runId, ...cols.map(k => set[k])],
  ), { bypassTriggers: true });
}

/** Every audit event of a run, as stored. */
export async function eventsOf(pool: Pool, runId: string): Promise<Array<Record<string, unknown>>> {
  const { rows } = await pool.query('SELECT * FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no', [runId]);
  return rows;
}
