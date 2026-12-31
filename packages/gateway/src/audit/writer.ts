import type { PoolClient } from 'pg';
import type { KeyRing } from '../config';
import type { Clock } from '../clock';
import { AuditEventInput, ChainedEvent, chainEvent, chainedEventFromRow, eventHashProblem } from './chain';
import { alertOnce } from './alerts';

type EventRow = Parameters<typeof chainedEventFromRow>[0];
import { assertJsonbSafe } from './jsonbSafe';
import { SafeMessageError } from '../logging/safeError';
import { AUDIT_EVENT_MAX_BYTES, eventColumns } from '../db/sizeLimits';
import { forEachEvent, forEachEventAt } from './eventReads';
import { noteWritten } from '../runIndex/localEvents';

/**
 * How far ahead of DB time a new event may be stamped to keep created_at
 * non-decreasing after a verified event (a small step back of the database
 * clock). The database refuses created_at more than 2 seconds ahead
 * (migration 026), so this must stay below that.
 */
export const MAX_FOLLOW_AHEAD_MS = 1_000;

/** The head event is read with the time when it is at most this large; a larger one within the byte budget (src/db/byteBudget.ts). */
const HEAD_READ_INLINE_BYTES = 256 * 1024;

/** What eventTimeAfter decided, and the alert to raise (if any). */
export interface EventTime {
  at: Date;
  alert?: { step: 'audit_head_time_unverified' | 'audit_clock_skew'; seqNo: number; detail: string };
}

/**
 * Pure: the time to stamp the next events with. DB time, unless the head
 * event is VERIFIED (its own HMAC) and at most MAX_FOLLOW_AHEAD_MS ahead of
 * DB time, in which case its time (created_at never goes backwards for a
 * small clock step). Time is never taken from an unverified row: any role
 * that can insert one could otherwise pick the time genuine events are signed
 * with (an approval that stays young, a decision after its TTL). A verified
 * head further ahead means the database clock stepped back by more than that:
 * DB time, and an alert.
 */
export function eventTimeAfter(dbNow: Date, head: ChainedEvent | null, keyRing: KeyRing<string>): EventTime {
  if (head === null) return { at: dbNow };
  const why = eventHashProblem(head, keyRing);
  if (why !== null) {
    return { at: dbNow, alert: { step: 'audit_head_time_unverified', seqNo: head.seqNo, detail: why } };
  }
  const prev = Date.parse(head.createdAt);
  if (!(prev > dbNow.getTime())) return { at: dbNow };
  if (prev - dbNow.getTime() <= MAX_FOLLOW_AHEAD_MS) return { at: new Date(prev) };
  return {
    at: dbNow,
    alert: { step: 'audit_clock_skew', seqNo: head.seqNo, detail: `the head event is ${Math.round((prev - dbNow.getTime()) / 1000)}s ahead of database time` },
  };
}

/**
 * Acquires the chain-head lock once (audit_lock_head(), a FOR UPDATE inside the
 * database), computes all HMAC chain links in memory, and inserts all rows in a
 * single statement. The database moves the head as each row is stored and
 * accepts a row only at head + 1 with prev_event_hash = the head hash
 * (migration 026, append discipline); the writer never writes the head.
 *
 * Timestamp (the database is the single time authority):
 *   - Production (clock not provided): clock_timestamp() read after the lock is
 *     held, adjusted only by eventTimeAfter (a verified head event at most
 *     MAX_FOLLOW_AHEAD_MS ahead). An unverified or unreadable head row is
 *     ignored for time and reported (security alert, once per row).
 *   - Tests (clock provided): clock.now() is called AFTER the lock query returns,
 *     preserving the invariant that spy-clock tests can verify — the timestamp is
 *     always taken after the chain-head lock is acquired. The database refuses a
 *     created_at that is not finite or more than 2 s ahead, injected or not.
 *
 * No value in the head row (or its event) makes this throw.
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

  const { rows } = await client.query<{ seq_no: string; event_hash: string }>(
    'SELECT h.seq_no, h.event_hash FROM public.audit_lock_head() h',
  );
  if (rows.length !== 1) throw new SafeMessageError('audit_chain_head missing — run migrations');
  const headRow = rows[0]!; // length checked above

  let now: Date;
  if (clock) {
    // Test path: injected clock wins; called AFTER the lock query so spy-clock
    // tests can verify the timestamp is taken after the FOR UPDATE.
    now = clock.now();
  } else {
    // Production path: DB time, read with the lock held, and the head event (if any).
    const { rows: t } = await client.query<EventRow & { db_now: Date }>(
      `SELECT clock_timestamp() AS db_now, ${eventColumns('e', HEAD_READ_INLINE_BYTES)}
         FROM (SELECT 1) one LEFT JOIN audit_events e ON e.seq_no = $1::bigint`,
      [headRow.seq_no],
    );
    const r = t[0]!;
    const size = Number(r.byte_size ?? 0);
    const decide = (row: EventRow | null) => eventTimeAfter(r.db_now, row === null ? null : chainedEventFromRow(row), keyRing);
    let decided = decide(r.seq_no === null || r.seq_no === undefined ? null : r);
    if (size > HEAD_READ_INLINE_BYTES && size <= AUDIT_EVENT_MAX_BYTES) {
      await forEachEventAt<EventRow>(client, [{ seq: Number(r.seq_no), seqText: String(r.seq_no), size }], page => { decided = decide(page[0] ?? null); });
    }
    if (decided.alert) {
      alertOnce(`t:${decided.alert.step}:${decided.alert.seqNo}`, { ...decided.alert },
        decided.alert.step === 'audit_clock_skew'
          ? 'audit writer: the last event is far ahead of database time (clock stepped back?); new events use database time'
          : 'audit writer: the chain head event is not verified; its time is ignored (run verify-chain)');
    }
    now = decided.at;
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

  // The database moves the head to the last row (trigger audit_events_append).
  await client.query(`INSERT INTO audit_events ${cols} VALUES ${ph}`, vals);
  // The run index applies them once they are stored (src/runIndex/localEvents.ts).
  noteWritten(events);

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

/** The whole chain in memory, in seq order: for tests and small chains only (verify-chain walks any chain page by page). */
export async function loadChain(client: PoolClient): Promise<ChainedEvent[]> {
  const out: ChainedEvent[] = [];
  await forEachEvent<EventRow>(client, 'true', [], page => { for (const r of page) out.push(chainedEventFromRow(r)); });
  return out;
}
