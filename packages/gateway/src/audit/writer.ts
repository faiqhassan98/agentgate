import type { PoolClient } from 'pg';
import type { KeyRing } from '../config';
import type { Clock } from '../clock';
import { AuditEventInput, ChainedEvent, chainEvent } from './chain';
import { assertJsonbSafe } from './jsonbSafe';

/**
 * Acquires the chain-head FOR UPDATE lock once, computes all HMAC chain links in
 * memory, inserts all rows in a single statement, and updates the head once.
 *
 * The timestamp is taken AFTER the lock so seq_no order matches created_at order
 * even when multiple batches are flushed concurrently — the lock serialises
 * flushes and each batch gets clock.now() at the moment it holds the lock.
 *
 * An empty inputs array is a no-op: the lock is never taken.
 */
export async function batchFlush(
  client: PoolClient,
  inputs: AuditEventInput[],
  keyRing: KeyRing<string>,
  clock: Clock,
): Promise<ChainedEvent[]> {
  if (inputs.length === 0) return [];

  for (const input of inputs) {
    assertJsonbSafe(input.payloadRedacted);
    assertJsonbSafe(input.metadata);
  }

  const { rows } = await client.query<{ seq_no: string; event_hash: string }>(
    'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE',
  );
  if (rows.length !== 1) throw new Error('audit_chain_head missing — run migrations');

  const now = clock.now();
  let head = { seqNo: Number(rows[0].seq_no), eventHash: rows[0].event_hash };
  const events: ChainedEvent[] = [];
  for (const input of inputs) {
    const ev = chainEvent(input, head, keyRing, now);
    events.push(ev);
    head = { seqNo: ev.seqNo, eventHash: ev.eventHash };
  }

  const cols =
    '(seq_no,action_run_id,event_type,actor_id,tool_name,payload_hash,' +
    'payload_redacted,metadata,prev_event_hash,event_hash,hmac_key_id,created_at,hash_version)';
  const ph = events
    .map((_, i) => {
      const o = i * 13;
      return `($${o+1},$${o+2},$${o+3},$${o+4},$${o+5},$${o+6},$${o+7}::jsonb,$${o+8}::jsonb,$${o+9},$${o+10},$${o+11},$${o+12},$${o+13})`;
    })
    .join(',');
  const vals = events.flatMap(ev => [
    ev.seqNo, ev.actionRunId, ev.eventType, ev.actorId, ev.toolName, ev.payloadHash,
    ev.payloadRedacted != null ? JSON.stringify(ev.payloadRedacted) : null,
    ev.metadata != null ? JSON.stringify(ev.metadata) : null,
    ev.prevEventHash, ev.eventHash,
    ev.hmacKeyId, ev.createdAt, ev.hashVersion,
  ]);

  await client.query(`INSERT INTO audit_events ${cols} VALUES ${ph}`, vals);
  await client.query(
    'UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1',
    [head.seqNo, head.eventHash],
  );

  return events;
}

/**
 * Appends one event. MUST be called inside the caller's transaction, so the
 * audit row commits or rolls back together with the state change it records.
 * Delegates to batchFlush so there is a single chain-building implementation.
 *
 * Takes a Clock (not a pre-computed Date) so the timestamp is taken AFTER the
 * FOR UPDATE lock — consistent with batchFlush's guarantee that seq_no order
 * matches created_at order.
 */
export async function appendAuditEvent(
  client: PoolClient, input: AuditEventInput, keyRing: KeyRing<string>, clock: Clock,
): Promise<ChainedEvent> {
  const [ev] = await batchFlush(client, [input], keyRing, clock);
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
    hashVersion: r.hash_version ?? 1,
  }));
}
