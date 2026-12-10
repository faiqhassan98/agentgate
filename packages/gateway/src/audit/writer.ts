import type { PoolClient } from 'pg';
import type { KeyRing } from '../config';
import { AuditEventInput, ChainedEvent, chainEvent } from './chain';

/**
 * Appends one event. MUST be called inside the caller's transaction, so the
 * audit row commits or rolls back together with the state change it records.
 * `SELECT ... FOR UPDATE` on the single head row serialises concurrent appends;
 * because seq_no comes from the head (not a sequence), a rollback leaves no gap.
 */
export async function appendAuditEvent(
  client: PoolClient, input: AuditEventInput, keyRing: KeyRing<string>, now = new Date(),
): Promise<ChainedEvent> {
  const { rows } = await client.query<{ seq_no: string; event_hash: string }>(
    'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE');
  if (rows.length !== 1) throw new Error('audit_chain_head missing — run migrations');
  const ev = chainEvent(input, { seqNo: Number(rows[0].seq_no), eventHash: rows[0].event_hash }, keyRing, now);

  await client.query(
    `INSERT INTO audit_events
       (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
        payload_redacted, metadata, prev_event_hash, event_hash, hmac_key_id, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
    [ev.seqNo, ev.actionRunId, ev.eventType, ev.actorId, ev.toolName, ev.payloadHash,
     ev.payloadRedacted ?? null, ev.metadata ?? null, ev.prevEventHash, ev.eventHash,
     ev.hmacKeyId, ev.createdAt]);
  await client.query('UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1',
    [ev.seqNo, ev.eventHash]);
  return ev;
}

export async function loadChain(client: PoolClient): Promise<ChainedEvent[]> {
  const { rows } = await client.query('SELECT * FROM audit_events ORDER BY seq_no');
  return rows.map(r => ({
    seqNo: Number(r.seq_no), actionRunId: r.action_run_id, eventType: r.event_type,
    actorId: r.actor_id, toolName: r.tool_name, payloadHash: r.payload_hash,
    payloadRedacted: r.payload_redacted ?? undefined, metadata: r.metadata ?? undefined,
    prevEventHash: r.prev_event_hash, eventHash: r.event_hash,
    hmacKeyId: r.hmac_key_id ?? 'k1',
    createdAt: new Date(r.created_at).toISOString(),
  }));
}
