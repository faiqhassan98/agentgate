/**
 * Approval receipts: building, storing, and repairing missing ones.
 *
 * A receipt is written right after the approve/reject transaction commits, as
 * a separate step. If the database goes away in between (or the gateway dies),
 * the decision stands but has no receipt. Receipt repair finds such decisions
 * and signs the receipt afterwards.
 *
 * Repair holds the receipt signing key, and the database role it runs as can
 * insert rows into action_runs, audit_events and quorum_votes. So it must never
 * sign what those tables merely say: it signs only a decision it can PROVE from
 * the HMAC-chained audit log (src/audit/chain.ts, verified with the chain's own
 * code), and every refusal is logged as a security error. proveDecision lists
 * the checks; docs/operations.md ("Missing approval receipts") says what they
 * can't detect.
 *
 * A repaired receipt says so inside the signed content (repaired_at). Decisions
 * whose audit event carries no receipt marker (made while signing was off, or
 * before markers existed) are never repaired automatically; an operator can
 * backfill them with the repair-receipts CLI, and those receipts also list the
 * fields that could not be proven (unverified).
 *
 * The automatic repair runs at startup and in every sweeper cycle, on any
 * number of instances at once: the insert is ON CONFLICT DO NOTHING on the
 * correlation_id primary key, so a receipt is stored once. With receipt signing
 * off it does nothing.
 */
import type { Pool } from 'pg';
import type { GatewayConfig, KeyRing } from '../config';
import {
  CURRENT_HASH_VERSION, chainedEventFromRow, eventHashProblem, linkProblem, type ChainedEvent,
} from '../audit/chain';
import { ReasonCode } from '../errors/codes';
import { makeAad, rehashStoredPayload } from '../crypto/payload';
import { isUnavailableError } from '../db/pool';
import { logger } from '../logger';
import { signReceipt, type ReceiptKeyPair } from './signer';
import type { ApprovalReceipt, DecisionReceiptMarker, StoredReceipt, UnverifiedReceiptField } from './types';

/** Decisions older than this are not looked at automatically (bounds the scan; covers any realistic outage). */
export const RECEIPT_REPAIR_LOOKBACK_DAYS = 7;
/** Decisions younger than this are left to the normal receipt path, which runs right after the decision. */
export const RECEIPT_REPAIR_MIN_AGE_SECONDS = 120;
/** A decision that could not be processed (not a refusal) is tried again after this long. */
const RETRY_AFTER_ERROR_MS = 10 * 60_000;
/** A genuine decision can be stamped a moment after the TTL check that allowed it. */
const TTL_SLACK_MS = 60_000;

export interface ReceiptSource {
  correlationId: string;
  toolName: string;
  catalogVersion: string | null;
  payloadHash: string;
  ttlExpiresAt: Date | null;
  quorumThreshold: number;
  decision: 'approved' | 'rejected';
  /** The decision event's actor: the approver (quorum: the one who completed it). */
  approverId: string;
  event: { seqNo: number; eventHash: string; createdAt: Date };
  /** Quorum runs only: every approver, in vote order. */
  approverIds?: string[];
}

/** The receipt for a recorded decision. The one place its fields are chosen. */
export function buildReceipt(src: ReceiptSource, activeKeyId: string): ApprovalReceipt {
  return {
    v: 1,
    correlation_id: src.correlationId,
    tool_name: src.toolName,
    catalog_version: src.catalogVersion,
    binding_hash: src.payloadHash,
    decision: src.decision,
    approver_id: src.approverId,
    decided_at: new Date(src.event.createdAt).toISOString(),
    ttl_expires_at: src.ttlExpiresAt ? src.ttlExpiresAt.toISOString() : null,
    audit_seq_no: src.event.seqNo,
    audit_event_hash: src.event.eventHash,
    hash_version: CURRENT_HASH_VERSION,
    key_id: activeKeyId,
    ...(src.quorumThreshold > 1 ? { approver_ids: src.approverIds, quorum_threshold: src.quorumThreshold } : {}),
  };
}

export async function fetchApproverIds(pool: Pool, runId: string): Promise<string[]> {
  const { rows } = await pool.query<{ approver_id: string }>(
    `SELECT approver_id FROM quorum_votes WHERE action_run_id = $1 ORDER BY voted_at ASC`,
    [runId],
  );
  return rows.map(r => r.approver_id);
}

/** Stores a signed receipt once. Returns false if the run already had one. */
export async function insertReceipt(pool: Pool, stored: StoredReceipt): Promise<boolean> {
  const { rowCount } = await pool.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id)
     VALUES ($1, $2, $3::jsonb, $4, $5)
     ON CONFLICT DO NOTHING`,
    [stored.receipt.correlation_id, stored.receipt.decision, JSON.stringify(stored.receipt), stored.signature, stored.receipt.key_id],
  );
  return rowCount === 1;
}

// ── Proving a decision ───────────────────────────────────────────────────────

/** Everything repair needs from the gateway's configuration. */
export interface RepairContext {
  auditKeys: KeyRing<string>;
  receiptKeys: KeyRing<ReceiptKeyPair>;
  payloadKeys: KeyRing<Buffer>;
  identityMode: 'env' | 'db';
  /** env mode: the one approver identity. */
  approverId: string;
}

/** The repair context, or undefined when receipt signing is off (repair then does nothing). */
export function repairContext(
  config: Pick<GatewayConfig, 'auditHmacKeys' | 'receiptSigningKeys' | 'payloadKeys' | 'identityMode' | 'approverId'>,
): RepairContext | undefined {
  if (!config.receiptSigningKeys) return undefined;
  return {
    auditKeys: config.auditHmacKeys,
    receiptKeys: config.receiptSigningKeys,
    payloadKeys: config.payloadKeys,
    identityMode: config.identityMode,
    approverId: config.approverId,
  };
}

/** The check a decision failed. Each one is a reason not to sign. */
export type RefusalCheck =
  | 'event_hmac'           // an event's own HMAC (or key ID / hash version) is wrong
  | 'chain_link'           // an event doesn't link to its neighbours / the chain head
  | 'decision'             // the decision event isn't an approval or an approver rejection
  | 'proposed_event'       // no single verified 'proposed' event, or the run row doesn't match it
  | 'tool_name'
  | 'payload_hash'
  | 'catalog_version'
  | 'payload_ciphertext'   // the stored ciphertext doesn't decrypt to the proposed payload
  | 'marker'               // no receipt marker (signing was off), and no operator backfill
  | 'ttl'
  | 'quorum_threshold'
  | 'quorum_votes'
  | 'self_approval'
  | 'approver_not_allowed';

export type ProofResult =
  | { ok: true; receipt: ApprovalReceipt }
  | { ok: false; check: RefusalCheck; detail: string };

class Refusal {
  constructor(readonly check: RefusalCheck, readonly detail: string) {}
}
function refuse(check: RefusalCheck, detail: string): never {
  throw new Refusal(check, detail);
}

/** A decision with no receipt, as the tables describe it. Only a starting point: nothing here is trusted. */
export interface Candidate {
  id: string;
  correlation_id: string;
  actor_id: string;
  idempotency_key: string;
  tool_name: string;
  catalog_version: string | null;
  payload_hash: string;
  payload_encrypted: Buffer | null;
  payload_key_id: string | null;
  ttl_expires_at: Date | null;
  quorum_threshold: number;
  decision_seq: string;
  decision_at: Date;
  db_now: Date;
}

// SELECT * from audit_events; chainedEventFromRow reads it.
type EventRow = Parameters<typeof chainedEventFromRow>[0];

/** Verifies events against the chain with the chain's own code; caches what passed. */
class ChainProof {
  private readonly ok = new Set<number>();
  constructor(private readonly pool: Pool, private readonly keys: KeyRing<string>) {}

  /** Each event's HMAC, and its links to the events before and after it (or to the chain head). */
  async verify(events: ChainedEvent[]): Promise<void> {
    const todo = events.filter(e => !this.ok.has(e.seqNo));
    if (todo.length === 0) return;
    for (const e of todo) {
      const why = eventHashProblem(e, this.keys);
      if (why) refuse('event_hmac', `audit event #${e.seqNo}: ${why}`);
    }
    const seqs = [...new Set(todo.flatMap(e => [e.seqNo - 1, e.seqNo + 1]).filter(n => n > 0))];
    // One statement, one snapshot: an append commits its event and the head together.
    const { rows } = await this.pool.query<Record<string, unknown> & { head_seq: string; head_hash: string }>(
      `SELECT e.*, h.seq_no AS head_seq, h.event_hash AS head_hash
         FROM audit_chain_head h
         LEFT JOIN audit_events e ON e.seq_no = ANY($1::bigint[])
        WHERE h.id = 1`,
      [seqs],
    );
    const first = rows[0];
    if (!first) refuse('chain_link', 'audit_chain_head missing');
    const head = { seqNo: Number(first.head_seq), eventHash: first.head_hash };
    const near = new Map<number, ChainedEvent>();
    for (const r of rows) {
      if (r['seq_no'] === null) continue;
      const ev = chainedEventFromRow(r as unknown as EventRow);
      near.set(ev.seqNo, ev);
    }

    for (const e of todo) {
      const before = e.seqNo === 1 ? null : near.get(e.seqNo - 1);
      if (before === undefined) refuse('chain_link', `audit event #${e.seqNo}: the event before it is missing`);
      if (before) {
        const why = eventHashProblem(before, this.keys);
        if (why) refuse('chain_link', `audit event #${before.seqNo} (before #${e.seqNo}): ${why}`);
      }
      const link = linkProblem(before, e);
      if (link) refuse('chain_link', `audit event #${e.seqNo}: ${link}`);

      const after = near.get(e.seqNo + 1);
      if (after) {
        const why = eventHashProblem(after, this.keys) ?? linkProblem(e, after);
        if (why) refuse('chain_link', `audit event #${after.seqNo} (after #${e.seqNo}): ${why}`);
      } else if (head.seqNo !== e.seqNo || head.eventHash !== e.eventHash) {
        refuse('chain_link', `audit event #${e.seqNo}: no event follows it and it is not the chain head`);
      }
    }
    for (const e of todo) this.ok.add(e.seqNo);
  }
}

function metaOf(e: ChainedEvent): Record<string, unknown> {
  return typeof e.metadata === 'object' && e.metadata !== null && !Array.isArray(e.metadata)
    ? e.metadata as Record<string, unknown> : {};
}

function markerOf(e: ChainedEvent): DecisionReceiptMarker | null {
  const m = metaOf(e)['receipt'];
  if (typeof m !== 'object' || m === null) return null;
  const r = m as Record<string, unknown>;
  if (typeof r['key_id'] !== 'string') return null;
  if (r['ttl_expires_at'] !== null && typeof r['ttl_expires_at'] !== 'string') return null;
  if (typeof r['quorum_threshold'] !== 'number' || !Number.isInteger(r['quorum_threshold'])) return null;
  return { key_id: r['key_id'], ttl_expires_at: r['ttl_expires_at'], quorum_threshold: r['quorum_threshold'] };
}

const iso = (d: Date | null): string | null => (d ? d.toISOString() : null);

/**
 * Proves one decision from the audit chain and returns the receipt to sign, or
 * the first check it failed. Nothing taken from action_runs or quorum_votes is
 * used unless a verified event says the same.
 *
 *  1. The decision event: own HMAC, linked to its neighbours (event_hmac, chain_link).
 *  2. It is an approval from pending_approval, or a rejection for REJECTED_BY_APPROVER (decision).
 *  3. The run's one 'proposed' event, verified the same way; the run row's
 *     proposer and idempotency key match it (proposed_event).
 *  4. Tool name, payload hash and catalog version: the decision event, the
 *     proposed event and the run row agree (tool_name, payload_hash, catalog_version).
 *  5. Where the ciphertext is still stored, it decrypts (bound to the proposed
 *     event's proposer, idempotency key, tool and catalog) to that payload hash (payload_ciphertext).
 *  6. The receipt marker in the decision event (marker); with it, TTL and quorum
 *     threshold are proven (ttl, quorum_threshold). Without it (operator
 *     backfill only) they come from the run row and are listed as unverified.
 *  7. Quorum: the verified quorum_vote events, distinct, for this payload,
 *     agree with quorum_votes, reach the threshold, end with the completing
 *     approver; no votes on a single-approver run (quorum_votes).
 *  8. Every approver is not the proposer (self_approval) and was allowed to
 *     approve when they acted (approver_not_allowed): env mode, the configured
 *     approver; db mode, a verified identity_created event with role approver
 *     before the vote/decision, no verified identity_disabled before it, and
 *     the identities row with role approver.
 */
export async function proveDecision(
  pool: Pool, ctx: RepairContext, cand: Candidate, opts: { allowUnmarked: boolean },
): Promise<ProofResult> {
  try {
    return { ok: true, receipt: await prove(pool, ctx, cand, opts) };
  } catch (err) {
    if (err instanceof Refusal) return { ok: false, check: err.check, detail: err.detail };
    throw err;
  }
}

async function prove(pool: Pool, ctx: RepairContext, cand: Candidate, opts: { allowUnmarked: boolean }): Promise<ApprovalReceipt> {
  const chain = new ChainProof(pool, ctx.auditKeys);
  const { rows } = await pool.query<EventRow>(
    'SELECT * FROM audit_events WHERE action_run_id = $1 ORDER BY seq_no', [cand.id]);
  const events = rows.map(chainedEventFromRow);

  // 1–2. The decision.
  const decisionSeq = Number(cand.decision_seq);
  const d = events.find(e => e.seqNo === decisionSeq);
  if (!d || d.actionRunId !== cand.id) refuse('decision', `no decision event #${decisionSeq} for this run`);
  await chain.verify([d]);
  const dm = metaOf(d);
  if (d.eventType === 'approved') {
    if (dm['from'] !== 'pending_approval' || dm['to'] !== 'approved') refuse('decision', `audit event #${d.seqNo} is not an approval of a pending run`);
  } else if (d.eventType === 'rejected') {
    if (dm['to'] !== 'rejected' || dm['reason'] !== ReasonCode.REJECTED_BY_APPROVER) refuse('decision', `audit event #${d.seqNo} is not a rejection by an approver`);
  } else {
    refuse('decision', `audit event #${d.seqNo} is a '${d.eventType}' event`);
  }
  const decision = d.eventType as 'approved' | 'rejected';

  // 3. The proposal.
  const proposals = events.filter(e => e.eventType === 'proposed');
  if (proposals.length !== 1) refuse('proposed_event', `the run has ${proposals.length} proposed events`);
  const p = proposals[0]!;
  if (p.seqNo >= d.seqNo) refuse('proposed_event', 'the proposed event comes after the decision');
  await chain.verify([p]);
  const pm = metaOf(p);
  if (cand.actor_id !== p.actorId || cand.idempotency_key !== pm['idempotency_key']) {
    refuse('proposed_event', 'the run row does not match its proposed event (proposer or idempotency key)');
  }

  // 4. What was decided.
  if (d.toolName !== p.toolName || cand.tool_name !== p.toolName) refuse('tool_name', 'tool name differs between the proposed event, the decision event and the run row');
  if (d.payloadHash !== p.payloadHash || cand.payload_hash !== p.payloadHash) refuse('payload_hash', 'payload hash differs between the proposed event, the decision event and the run row');
  const pcv = pm['catalog_version'];
  if (pcv !== undefined && typeof pcv !== 'string') refuse('catalog_version', 'the proposed event has an invalid catalog_version');
  const catalogVersion = pcv ?? null;
  if (cand.catalog_version !== catalogVersion) refuse('catalog_version', 'catalog version differs between the proposed event and the run row');

  // 5. The stored payload, while it still exists.
  if (cand.payload_encrypted) {
    let rehashed: string | null = null;
    try {
      rehashed = rehashStoredPayload(
        ctx.payloadKeys, cand.payload_key_id ?? ctx.payloadKeys.activeKeyId, cand.payload_encrypted,
        makeAad(p.actorId, String(pm['idempotency_key']), p.toolName, catalogVersion),
        p.toolName, catalogVersion,
      );
    } catch { /* refused below */ }
    if (rehashed !== p.payloadHash) refuse('payload_ciphertext', 'the stored ciphertext does not decrypt to the proposed payload');
  }

  // 6. Marker: TTL and quorum threshold.
  const marker = markerOf(d);
  let unverified: UnverifiedReceiptField[] | undefined;
  if (marker) {
    if (marker.ttl_expires_at !== iso(cand.ttl_expires_at)) refuse('ttl', 'the run row TTL differs from the one recorded in the decision event');
    if (marker.quorum_threshold !== cand.quorum_threshold) refuse('quorum_threshold', 'the run row quorum threshold differs from the one recorded in the decision event');
  } else {
    if (!opts.allowUnmarked) refuse('marker', 'the decision event has no receipt marker (receipt signing was off, or the decision predates markers)');
    unverified = ['quorum_threshold', 'ttl_expires_at'];
    // What can still be checked without a marker.
    if (pm['risk_tier'] !== 3 && cand.quorum_threshold !== 1) refuse('quorum_threshold', 'only tier-3 runs can have a quorum');
  }
  if (cand.ttl_expires_at && new Date(d.createdAt).getTime() > cand.ttl_expires_at.getTime() + TTL_SLACK_MS) {
    refuse('ttl', 'the decision was recorded after the run expired');
  }

  // 7. Votes.
  const threshold = cand.quorum_threshold;
  const votes = events.filter(e => e.eventType === 'quorum_vote');
  if (votes.some(v => v.seqNo > d.seqNo)) refuse('quorum_votes', 'a vote is recorded after the decision');
  await chain.verify(votes);
  const voters = votes.map(v => v.actorId);
  if (votes.some(v => metaOf(v)['approver_id'] !== v.actorId || v.payloadHash !== p.payloadHash)) {
    refuse('quorum_votes', 'a vote event names another approver or another payload');
  }
  if (new Set(voters).size !== voters.length) refuse('quorum_votes', 'an approver voted twice');
  const tableVoters = await fetchApproverIds(pool, cand.id);
  if (tableVoters.length !== voters.length || [...tableVoters].sort().join('\n') !== [...voters].sort().join('\n')) {
    refuse('quorum_votes', 'quorum_votes does not match the vote events in the audit log');
  }
  if (threshold <= 1 && voters.length > 0) refuse('quorum_votes', 'votes on a single-approver run');
  if (threshold > 1 && decision === 'approved') {
    if (voters.length < threshold) refuse('quorum_votes', `${voters.length} verified votes, ${threshold} needed`);
    if (voters[voters.length - 1] !== d.actorId) refuse('quorum_votes', 'the approval is not by the approver who cast the last vote');
  }

  // 8. Approvers.
  const acts: Array<{ id: string; seqNo: number }> = [...votes.map(v => ({ id: v.actorId, seqNo: v.seqNo })), { id: d.actorId, seqNo: d.seqNo }];
  for (const a of acts) if (a.id === p.actorId) refuse('self_approval', `approver '${a.id}' proposed this run`);
  await checkApproversAllowed(pool, ctx, chain, acts);

  const receipt = buildReceipt({
    correlationId: cand.correlation_id,
    toolName: p.toolName,
    catalogVersion,
    payloadHash: p.payloadHash,
    ttlExpiresAt: cand.ttl_expires_at,
    quorumThreshold: threshold,
    decision,
    approverId: d.actorId,
    event: { seqNo: d.seqNo, eventHash: d.eventHash, createdAt: new Date(d.createdAt) },
    // Same order as the normal path (vote time); the set was checked against the chain above.
    ...(threshold > 1 ? { approverIds: tableVoters } : {}),
  }, ctx.receiptKeys.activeKeyId);
  return { ...receipt, repaired_at: cand.db_now.toISOString(), ...(unverified ? { unverified } : {}) };
}

async function checkApproversAllowed(
  pool: Pool, ctx: RepairContext, chain: ChainProof, acts: Array<{ id: string; seqNo: number }>,
): Promise<void> {
  if (ctx.identityMode === 'env') {
    for (const a of acts) {
      if (a.id !== ctx.approverId) refuse('approver_not_allowed', `'${a.id}' is not the configured approver`);
    }
    return;
  }
  const ids = [...new Set(acts.map(a => a.id))];
  const { rows: idRows } = await pool.query<{ id: string; role: string }>(
    'SELECT id, role FROM identities WHERE id = ANY($1::text[])', [ids]);
  const { rows: evRows } = await pool.query<EventRow>(
    `SELECT * FROM audit_events
      WHERE action_run_id IS NULL AND event_type IN ('identity_created', 'identity_disabled')
        AND metadata->>'identity_id' = ANY($1::text[])
      ORDER BY seq_no`, [ids]);
  const idEvents = evRows.map(chainedEventFromRow);
  await chain.verify(idEvents);
  for (const a of acts) {
    const row = idRows.find(r => r.id === a.id);
    const created = idEvents.some(e => e.eventType === 'identity_created' && e.seqNo < a.seqNo
      && metaOf(e)['identity_id'] === a.id && metaOf(e)['role'] === 'approver');
    const disabled = idEvents.some(e => e.eventType === 'identity_disabled' && e.seqNo < a.seqNo
      && metaOf(e)['identity_id'] === a.id);
    if (!row || row.role !== 'approver' || !created || disabled) {
      refuse('approver_not_allowed', `'${a.id}' was not an active approver identity at audit event #${a.seqNo}`);
    }
  }
}

// ── Finding candidates ───────────────────────────────────────────────────────

export interface CandidateQuery {
  /** Decision time window (DB time). since null = the last RECEIPT_REPAIR_LOOKBACK_DAYS days. */
  since: Date | null;
  until: Date | null;
  /** Include decisions without a receipt marker (operator backfill only). */
  includeUnmarked: boolean;
  /** Correlation IDs to leave out. */
  skip: string[];
  /** Keyset cursor: only decisions after this one. */
  after: { decidedAt: Date; id: string } | null;
  limit: number;
  /** Tests only: default RECEIPT_REPAIR_MIN_AGE_SECONDS. */
  minAgeSeconds?: number;
}

/**
 * Decisions with no receipt that a receipt could be signed for, oldest first.
 * Never fresher than RECEIPT_REPAIR_MIN_AGE_SECONDS: those are the normal path's.
 */
export async function findCandidates(pool: Pool, q: CandidateQuery): Promise<Candidate[]> {
  const { rows } = await pool.query<Candidate>(
    `SELECT ar.id, ar.correlation_id, ar.actor_id, ar.idempotency_key, ar.tool_name, ar.catalog_version,
            ar.payload_hash, ar.payload_encrypted, ar.payload_key_id, ar.ttl_expires_at, ar.quorum_threshold,
            ev.seq_no AS decision_seq, ev.created_at AS decision_at, clock_timestamp() AS db_now
       FROM action_runs ar
       CROSS JOIN LATERAL (
         SELECT seq_no, created_at, metadata, event_type
           FROM audit_events
          WHERE action_run_id = ar.id AND event_type IN ('approved', 'rejected')
          ORDER BY seq_no DESC
          LIMIT 1
       ) ev
      WHERE (ar.approved_by IS NOT NULL OR ar.current_state = 'rejected')
        AND ev.created_at >= COALESCE($1::timestamptz, clock_timestamp() - make_interval(days => $2))
        AND ev.created_at <  LEAST(COALESCE($3::timestamptz, 'infinity'::timestamptz),
                                   clock_timestamp() - make_interval(secs => $4))
        AND NOT EXISTS (SELECT 1 FROM approval_receipts r WHERE r.correlation_id = ar.correlation_id)
        AND (ev.event_type = 'approved' OR ev.metadata->>'reason' = $5)
        AND ($6::boolean OR ev.metadata ? 'receipt')
        AND NOT (ar.correlation_id::text = ANY($7::text[]))
        AND ($8::timestamptz IS NULL OR (ev.created_at, ar.id::text) > ($8::timestamptz, $9::text))
      ORDER BY ev.created_at, ar.id::text
      LIMIT $10`,
    [q.since, RECEIPT_REPAIR_LOOKBACK_DAYS, q.until, q.minAgeSeconds ?? RECEIPT_REPAIR_MIN_AGE_SECONDS, ReasonCode.REJECTED_BY_APPROVER,
      q.includeUnmarked, q.skip, q.after?.decidedAt ?? null, q.after?.id ?? null, q.limit],
  );
  return rows.map(r => ({ ...r, quorum_threshold: Number(r.quorum_threshold) }));
}

// ── Automatic repair (startup and sweeper) ───────────────────────────────────

/** Per process: refusals are logged once and not retried; errors are retried after a while. */
const refused = new Set<string>();
const retryAt = new Map<string, number>();

/** Test-only: forget refusals and errors seen by this process. */
export function resetRepairMemory_TEST_ONLY(): void { refused.clear(); retryAt.clear(); }

/** What one repair call did. */
export interface RepairStats {
  /** Decisions looked at (at most batchSize; fewer means there were no more). */
  examined: number;
  /** Receipts this call stored (another instance may store the rest). */
  stored: number;
}

/**
 * Signs the missing receipts of recent, marked decisions, up to batchSize per
 * call.
 * A decision that fails a check is refused (security error, logged once) and
 * one that can't be processed is skipped for a while; neither holds up the
 * others. Rethrows only when the database is unavailable.
 */
export async function repairMissingReceipts(
  pool: Pool,
  ctx: RepairContext | undefined,
  batchSize: number,
  /** Tests only. */
  opts: { minAgeSeconds?: number } = {},
): Promise<RepairStats> {
  if (!ctx) return { examined: 0, stored: 0 };
  const now = performance.now();
  for (const [id, at] of retryAt) if (at <= now) retryAt.delete(id);

  const candidates = await findCandidates(pool, {
    since: null, until: null, includeUnmarked: false,
    skip: [...refused, ...retryAt.keys()], after: null, limit: batchSize,
    ...(opts.minAgeSeconds !== undefined ? { minAgeSeconds: opts.minAgeSeconds } : {}),
  });
  let stored = 0;
  for (const c of candidates) {
    try {
      const proof = await proveDecision(pool, ctx, c, { allowUnmarked: false });
      if (!proof.ok) {
        refused.add(c.correlation_id);
        logger.error({ step: 'receipt_repair_refused', security: true, correlationId: c.correlation_id, check: proof.check, detail: proof.detail },
          'receipt repair refused: the decision could not be proven from the audit log; no receipt signed');
        continue;
      }
      if (await insertReceipt(pool, signReceipt(proof.receipt, ctx.receiptKeys))) {
        stored++;
        logger.info({ step: 'receipt_repaired', correlationId: c.correlation_id }, 'missing approval receipt created');
      }
    } catch (err) {
      if (isUnavailableError(err)) throw err;
      retryAt.set(c.correlation_id, now + RETRY_AFTER_ERROR_MS);
      logger.error({ step: 'receipt_repair_failed', correlationId: c.correlation_id, err },
        'receipt repair: could not process a decision; skipping it for now');
    }
  }
  return { examined: candidates.length, stored };
}
