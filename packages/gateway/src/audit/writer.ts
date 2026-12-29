import type { PoolClient } from 'pg';
import type { KeyRing } from '../config';
import type { Clock } from '../clock';
import { AuditEventInput, ChainedEvent, chainEvent } from './chain';
import { assertJsonbSafe } from './jsonbSafe';
import { SafeMessageError } from '../logging/safeError';

/**
 * Acquires the chain-head FOR UPDATE lock once, computes all HMAC chain links in
 * memory, inserts all rows in a single statement, and updates the head once.
 *
 * Timestamp strategy (DB is the single time authority):
 *   - Production (clock not provided): reads clock_timestamp() in the SAME
 *     statement as the FOR UPDATE so the time is captured while holding the lock.
 *     Monotonic clamp: if the previous event's created_at is LATER than db_now
 *     (NTP step-back), the batch is stamped with that previous time instead,
 *     preserving non-decreasing created_at order across the chain.
 *   - Tests (clock provided): clock.now() is called AFTER the lock query returns,
 *     preserving the invariant that spy-clock tests can verify — the timestamp is
 *     always taken after the chain-head lock is acquired.
 *
 * An empty inputs array is a no-op: the lock is never taken.
 */
export async function batchFlush(
  client: PoolClient,
  inputs: AuditEventInput[],
  keyRing: KeyRing<string>,
  clock?: Clock,
): Promise<ChainedEvent[]> {
  if (inputs.length === 0) return [];

  for (const input of inputs) {
    assertJsonbSafe(input.payloadRedacted);
    assertJsonbSafe(input.metadata);
  }

  const { rows } = await client.query<{
    seq_no: string; event_hash: string;
    db_now: Date; prev_created_at: Date | null;
  }>(
    `SELECT h.seq_no, h.event_hash,
            clock_timestamp() AS db_now,
            (SELECT created_at FROM audit_events WHERE seq_no = h.seq_no) AS prev_created_at
     FROM audit_chain_head h WHERE h.id = 1 FOR UPDATE`,
  );
  if (rows.length !== 1) throw new SafeMessageError('audit_chain_head missing — run migrations');
  const headRow = rows[0]!; // length checked above

  let now: Date;
  if (clock) {
    // Test path: injected clock wins; called AFTER the lock query so spy-clock
    // tests can verify the timestamp is taken after the FOR UPDATE.
    now = clock.now();
  } else {
    // Production path: use DB wall-clock, clamped to prevent NTP step-backs.
    const dbNow = headRow.db_now;
    const prevCreatedAt = headRow.prev_created_at;
    now = prevCreatedAt && prevCreatedAt > dbNow ? prevCreatedAt : dbNow;
  }
  let head = { seqNo: Number(headRow.seq_no), eventHash: headRow.event_hash };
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
  client: PoolClient, input: AuditEventInput, keyRing: KeyRing<string>, clock?: Clock,
): Promise<ChainedEvent> {
  const events = await batchFlush(client, [input], keyRing, clock);
  if (events.length !== 1) throw new SafeMessageError('batchFlush returned unexpected count');
  return events[0]!;
}

export async function loadChain(client: PoolClient): Promise<ChainedEvent[]> {
  const { rows } = await client.query('SELECT * FROM audit_events ORDER BY seq_no');
  return rows.map(r => ({
    seqNo: Number(r.seq_no), actionRunId: r.action_run_id, eventType: r.event_type,
    actorId: r.actor_id, toolName: r.tool_name, payloadHash: r.payload_hash,
    payloadRedacted: r.payload_redacted ?? undefined, metadata: r.metadata ?? undefined,
    prevEventHash: r.prev_event_hash, eventHash: r.event_hash,
    hmacKeyId: r.hmac_key_id,
    createdAt: new Date(r.created_at).toISOString(),
    hashVersion: r.hash_version,
  }));
}
