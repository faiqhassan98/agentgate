/**
 * Junk the gateway's database login (agentgate_app) can write without any key:
 * run rows moved through legal transitions, and audit events appended at the
 * chain head (each with an invalid HMAC, or a key id that was never registered).
 * Used by the flood and recovery tests and the benchmarks. Bulk statements, so
 * 100k rows take seconds.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';

export type JunkState = 'proposed' | 'pending_approval' | 'approved' | 'executing' | 'outcome_unknown'
  | 'rejected' | 'expired' | 'blocked' | 'failed' | 'executed';

const APPROVED = { to: 'approved', set: `, approved_by = 'junk-approver'` };
const PATH: Record<JunkState, Array<{ to: string; set?: string }>> = {
  proposed: [],
  pending_approval: [{ to: 'pending_approval' }],
  approved: [{ to: 'pending_approval' }, APPROVED],
  executing: [{ to: 'pending_approval' }, APPROVED, { to: 'executing' }],
  outcome_unknown: [{ to: 'pending_approval' }, APPROVED, { to: 'executing' },
    { to: 'executing', set: ', execution_claimed_at = clock_timestamp()' }, { to: 'outcome_unknown' }],
  // Finished states: the login chooses retention_delete_at in the terminal transition
  // (opts.retention: none, so retention never removes the row, or a far-future date).
  rejected: [{ to: 'pending_approval' }, { to: 'rejected' }],
  expired: [{ to: 'pending_approval' }, { to: 'expired' }],
  blocked: [{ to: 'blocked' }],
  failed: [{ to: 'pending_approval' }, APPROVED, { to: 'failed' }],
  executed: [{ to: 'pending_approval' }, APPROVED, { to: 'executing' }, { to: 'executed' }],
};
const TERMINAL = new Set(['rejected', 'expired', 'blocked', 'failed', 'executed']);

export interface JunkRun { id: string; correlationId: string }

/**
 * n junk runs in `state`, as the login writes them: with whatever created_at and
 * TTL it asks for (the database decides what is stored, migration 029).
 */
export async function junkRuns(app: Pool, n: number, opts: {
  state: JunkState; actor?: string; tool?: string; createdAt?: string; ttl?: string; tag?: string;
  /** Finished states only: retention_delete_at set in the terminal transition ('none': left empty). */
  retention?: 'none' | 'year9999';
  /**
   * 8 hex digits: the login picks the run ids, `<prefix>-0000-4000-8000-<n>`, so they sort
   * before random ids (the walk goes in id order). Default: random ids.
   */
  idPrefix?: string;
}): Promise<JunkRun[]> {
  if (opts.idPrefix !== undefined && !/^[0-9a-f]{8}$/.test(opts.idPrefix)) throw new Error('idPrefix: 8 hex digits');
  const batch = `junk-${randomUUID()}`;
  const c = await app.connect();
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL statement_timeout = 0');
    const { rows } = await c.query<{ id: string; correlation_id: string }>(
      `INSERT INTO action_runs (id, idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash,
                                current_state, risk_tier, ttl_expires_at, created_at, updated_at, idem_tag)
       SELECT ${opts.idPrefix !== undefined ? `('${opts.idPrefix}-0000-4000-8000-' || lpad(to_hex(g), 12, '0'))::uuid` : 'gen_random_uuid()'},
              $1 || '-' || g, gen_random_uuid()::text, $2, 'write', $3, repeat('c', 64), 'proposed', 2,
              ${opts.ttl ?? `clock_timestamp() + interval '6 days'`}, ${opts.createdAt ?? 'clock_timestamp()'}, ${opts.createdAt ?? 'clock_timestamp()'}, $4
         FROM generate_series(1, $5::int) g
       RETURNING id, correlation_id`,
      [batch, opts.tool ?? 'create_pull_request', opts.actor ?? 'junk-agent', opts.tag ?? null, n]);
    for (const step of PATH[opts.state]) {
      const keep = TERMINAL.has(step.to) && opts.retention === 'year9999' ? `, retention_delete_at = '9999-01-01'` : '';
      await c.query(`UPDATE action_runs SET current_state = $2${step.set ?? ''}${keep} WHERE idempotency_key LIKE $1 || '-%'`, [batch, step.to]);
    }
    await c.query('COMMIT');
    return rows.map(r => ({ id: r.id, correlationId: r.correlation_id }));
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

export interface JunkEvent {
  runId: string | null; type: string; actor?: string; tool?: string; payloadHash?: string;
  metadata: Record<string, unknown>; keyId?: string; eventHash?: string;
}

/**
 * Appends the events at the chain head, in order, in one statement (the login needs no key for
 * this), dated `ageSeconds` ago: the login chooses created_at, up to 2 s ahead (migration 026).
 */
export async function junkEvents(app: Pool, events: JunkEvent[], ageSeconds = 0): Promise<void> {
  const CHUNK = 10_000;
  for (let i = 0; i < events.length; i += CHUNK) {
    const part = events.slice(i, i + CHUNK);
    const c = await app.connect();
    try {
      await c.query('SET statement_timeout = 0');
      await c.query(
        `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash, payload_redacted, metadata,
                                   prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
         SELECT h.seq_no + e.n, e.run_id, e.type, e.actor, e.tool, e.payload_hash, NULL, e.metadata,
                CASE WHEN e.n = 1 THEN h.event_hash ELSE lag(e.event_hash) OVER (ORDER BY e.n) END,
                e.event_hash, e.key_id, clock_timestamp() - make_interval(secs => $9), 1
           FROM audit_lock_head() h,
                unnest($1::uuid[], $2::text[], $3::text[], $4::text[], $5::text[], $6::jsonb[], $7::text[], $8::text[])
                  WITH ORDINALITY AS e(run_id, type, actor, tool, payload_hash, metadata, key_id, event_hash, n)
          ORDER BY e.n`,
        [part.map(e => e.runId), part.map(e => e.type), part.map(e => e.actor ?? 'junk-agent'),
          part.map(e => e.tool ?? 'create_pull_request'), part.map(e => e.payloadHash ?? 'a'.repeat(64)),
          part.map(e => JSON.stringify(e.metadata)), part.map(e => e.keyId ?? 'k1'),
          part.map(e => e.eventHash ?? randomBytes(32).toString('hex')), ageSeconds]);
    } finally {
      c.release();
    }
  }
}

/** A junk 'proposed' event for a junk run, shaped like the gateway's (it can't carry a valid HMAC). */
export function junkProposal(r: JunkRun, opts: { actor?: string; idempotencyKey?: string; keyId?: string } = {}): JunkEvent {
  return {
    runId: r.id, type: 'proposed', actor: opts.actor ?? 'junk-agent', keyId: opts.keyId ?? 'k1',
    metadata: {
      correlation_id: r.correlationId, idempotency_key: opts.idempotencyKey ?? `junk-${r.id}`, action_class: 'write', risk_tier: 2,
      ttl_expires_at: new Date(Date.now() + 6 * 86400_000).toISOString(), quorum_threshold: 1,
    },
  };
}
