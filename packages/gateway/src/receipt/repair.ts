/**
 * Approval receipts: building, storing, and repairing missing ones.
 *
 * A receipt is written inside the approve/reject transaction. If signing or
 * storing it fails there, the decision still commits, with a
 * receipt_write_failed event, and has no receipt; so do decisions made before
 * this version during an outage. Receipt repair finds such decisions and
 * signs the receipt afterwards.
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
 * number of instances at once: the insert takes a per-decision advisory lock,
 * stores a receipt only if none that verifies is there yet, and stores it in
 * the decision's one slot (migration 028), so no decision ever gets a second
 * row from the gateway. Receipt rows that don't verify (junk the database
 * login inserted) are ignored and reported. With receipt signing off it does nothing.
 */
import type { Pool, PoolClient } from 'pg';
import type { GatewayConfig, KeyRing } from '../config';
import { CURRENT_HASH_VERSION, type ChainedEvent } from '../audit/chain';
import {
  attempt, ChainProof, lifecycleOf, loadBindingCutoff, loadRunEvents, metaOf, proveDecisionEvent, proveProposal, refuse,
  requireCorrelation, type ProofCheck, type RunRow,
} from '../audit/proof';
import { ReasonCode } from '../errors/codes';
import { makeAad, rehashStoredPayload } from '../crypto/payload';
import { isUnavailableError } from '../db/pool';
import { withinBudget } from '../db/byteBudget';
import { groupByBudget, readCost } from '../audit/eventReads';
import { logger } from '../logger';
import { signReceipt, verifyReceiptSig, type ReceiptKeyPair } from './signer';
import { alertOnce } from '../audit/alerts';
import { withClient } from '../db/pool';
import { receiptSlotTag } from '../audit/tags';
import { SafeMessageError } from '../logging/safeError';
import type { ApprovalReceipt, DecisionReceiptMarker, StoredReceipt, UnverifiedReceiptField } from './types';
import { boundedCiphertext, boundedPayloadKeyId, boundedText, eventKeyIdColumn, SIZE_LIMITS } from '../db/sizeLimits';

/** Decisions older than this are not looked at automatically (bounds the scan; covers any realistic outage). */
export const RECEIPT_REPAIR_LOOKBACK_DAYS = 7;
/** Decisions younger than this are left to the normal receipt path, which runs right after the decision. */
export const RECEIPT_REPAIR_MIN_AGE_SECONDS = 120;
/** A decision that could not be processed (not a refusal) is tried again after this long. */
const RETRY_AFTER_ERROR_MS = 10 * 60_000;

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

// ── Stored receipts: only one that verifies counts ──────────────────────────

/** The decision a receipt must be for (from a verified decision event). */
export interface DecisionRef {
  correlationId: string;
  decision: 'approved' | 'rejected';
  seqNo: number;
  eventHash: string;
  /** The audit key the decision event was written with: keys its receipt slot tag. */
  hmacKeyId: string;
}

/** The keys a receipt lookup needs: receipt keys to verify, audit keys for the slot tag. */
export interface ReceiptKeys {
  receipt: KeyRing<ReceiptKeyPair> | undefined;
  audit: KeyRing<string>;
}

export function receiptKeysOf(config: Pick<GatewayConfig, 'receiptSigningKeys' | 'auditHmacKeys'>): ReceiptKeys {
  return { receipt: config.receiptSigningKeys, audit: config.auditHmacKeys };
}

/** Rows from before migration 028 (no slot tag) are checked in pages of this many (all of them, if need be). */
export const LEGACY_RECEIPT_PAGE = 1000;
/** A stored receipt's fields are all short (ids, hashes, times, a quorum's approver ids): no genuine one comes near this. */
export const RECEIPT_MAX_BYTES = 1024 * 1024;
/** Budget for one stored ciphertext: node-postgres reads bytea as hex text, then as bytes. */
const CIPHERTEXT_COST = 3 * SIZE_LIMITS.payloadCiphertextBytes;
/** At most this many junk row ids are read for the receipt_invalid alert. */
export const JUNK_ROWS_REPORTED = 10;

/** Why a stored receipt doesn't count for decision `d`, or null if it does. */
export function receiptProblem(stored: StoredReceipt, keys: KeyRing<ReceiptKeyPair>, d: Omit<DecisionRef, 'hmacKeyId'>): string | null {
  const r = stored.receipt as Partial<ApprovalReceipt> | null;
  if (typeof r !== 'object' || r === null) return 'not a receipt';
  if (r.correlation_id !== d.correlationId || r.decision !== d.decision
      || r.audit_seq_no !== d.seqNo || r.audit_event_hash !== d.eventHash) {
    return 'it is not for this decision event';
  }
  const pair = typeof r.key_id === 'string' ? keys.keys.get(r.key_id) : undefined;
  if (!pair) return 'its key_id is not one of the gateway\'s receipt keys';
  if (typeof stored.signature !== 'string' || !verifyReceiptSig(stored.receipt, stored.signature, pair.publicKey)) {
    return 'its signature does not verify';
  }
  return null;
}

export type ReceiptLookup =
  | { kind: 'valid'; stored: StoredReceipt }
  /** Rows name the decision, but none of the rows searched verifies (junk: reported). */
  | { kind: 'invalid'; rows: number }
  | { kind: 'none' };

type ReceiptRow = { id: string; receipt_json: ApprovalReceipt; signature: string };

/**
 * The stored receipt for a verified decision. Any row can be junk inserted by
 * the database login, which can't choose a row's id (migration 028) but can
 * insert as many rows naming a decision as it likes. So no row count decides
 * the answer:
 *
 *  1. The decision's slot: the one row with (decision_seq_no, slot_tag), where
 *     the tag is an HMAC the login can't compute (src/audit/tags.ts). Every
 *     receipt the gateway has written since migration 028 is there.
 *  2. Rows from before migration 028 (no tag, id <= the cutoff the migration
 *     fixed): all of them, in pages, until one verifies. Untagged rows
 *     inserted later are never searched.
 *
 * A row counts only if its signature verifies with the gateway's receipt keys.
 * When none does and rows name the decision, the first few are reported
 * (receipt_invalid, security: true; one bounded query). With receipt signing
 * off nothing can be verified: 'none'.
 */
export async function findReceipt(
  db: Pool | PoolClient, keys: ReceiptKeys, d: DecisionRef, site = 'receipt_read',
): Promise<ReceiptLookup> {
  const receiptKeys = keys.receipt;
  if (!receiptKeys) return { kind: 'none' };
  const check = (r: ReceiptRow): StoredReceipt | null => {
    const stored = { receipt: r.receipt_json, signature: r.signature };
    return receiptProblem(stored, receiptKeys, d) === null ? stored : null;
  };

  const slot = receiptSlotTag(keys.audit, d);
  if (slot !== null) {
    const { rows } = await db.query<ReceiptRow>(
      `SELECT id, receipt_json, signature FROM public.approval_receipts WHERE decision_seq_no = $1 AND slot_tag = $2`,
      [d.seqNo, slot],
    );
    const found = rows[0] ? check(rows[0]) : null;
    if (found) return { kind: 'valid', stored: found };
  }

  // Before migration 028: every untagged row up to the cutoff (a fixed set), oldest first.
  // Located with their sizes, then loaded in groups within the byte budget: these rows had no
  // size limit. One larger than RECEIPT_MAX_BYTES is no receipt of the gateway's.
  let after = '0';
  for (;;) {
    const { rows } = await db.query<{ id: string; size: string }>(
      `SELECT id, octet_length(receipt_json::text) + octet_length(signature) AS size FROM public.approval_receipts
        WHERE decision_seq_no = $1 AND slot_tag IS NULL AND id > $2::bigint
          AND id <= (SELECT last_untagged_id FROM public.receipt_legacy_cutoff WHERE id = 1)
        ORDER BY id LIMIT $3`,
      [d.seqNo, after, LEGACY_RECEIPT_PAGE],
    );
    const fits = rows.map(r => ({ id: r.id, size: Number(r.size) })).filter(r => r.size <= RECEIPT_MAX_BYTES);
    for (const group of groupByBudget(fits)) {
      const found = await withinBudget(db, group.reduce((n, l) => n + readCost(l.size), 0),
        async c => (await c.query<ReceiptRow>(
          'SELECT id, receipt_json, signature FROM public.approval_receipts WHERE id = ANY($1::bigint[]) ORDER BY id', [group.map(l => l.id)])).rows,
        page => {
          for (const r of page) { const ok = check(r); if (ok) return ok; }
          return null;
        });
      if (found) return { kind: 'valid', stored: found };
    }
    if (rows.length < LEGACY_RECEIPT_PAGE) break;
    after = rows[rows.length - 1]!.id;
  }

  const { rows: junk } = await db.query<{ id: string }>(
    'SELECT id FROM public.approval_receipts WHERE decision_seq_no = $1 ORDER BY id LIMIT $2',
    [d.seqNo, JUNK_ROWS_REPORTED],
  );
  if (junk.length === 0) return { kind: 'none' };
  alertOnce(`receipt_invalid:${d.seqNo}`, {
    step: 'receipt_invalid', site, correlationId: d.correlationId, decisionSeqNo: d.seqNo,
    receiptRowIds: junk.map(r => r.id), detail: 'no receipt row for this decision verifies with the gateway\'s receipt keys',
  }, 'stored approval receipts name this decision but none verifies; they are ignored (not written by the gateway)');
  return { kind: 'invalid', rows: junk.length };
}

/** Advisory-lock namespace for "store a receipt for decision N" ('RCPT'). */
export const RECEIPT_LOCK_NS = 0x52435054;

/**
 * Stores a signed receipt for verified decision `d` unless it already has one
 * that verifies. Serialised per decision (advisory lock), and the row goes in
 * the decision's slot, which holds one row (migration 028): however often and
 * on however many instances repair runs, a decision gets at most one row from
 * the gateway. Junk rows for the decision don't stop it.
 * Returns false if nothing was stored (a valid receipt, or the slot, was taken).
 */
export async function insertReceipt(pool: Pool, stored: StoredReceipt, keys: ReceiptKeys, d: DecisionRef): Promise<boolean> {
  const r = stored.receipt;
  if (r.correlation_id !== d.correlationId || r.decision !== d.decision || r.audit_seq_no !== d.seqNo || r.audit_event_hash !== d.eventHash) {
    throw new SafeMessageError('insertReceipt: the receipt is not for this decision event');
  }
  const slot = receiptSlotTag(keys.audit, d);
  if (slot === null) throw new SafeMessageError('insertReceipt: the decision event\'s audit key is not in the key ring');
  return withClient(pool, async c => {
    await c.query('BEGIN');
    try {
      await c.query('SELECT pg_advisory_xact_lock($1, hashtext($2::text))', [RECEIPT_LOCK_NS, String(d.seqNo)]);
      if ((await findReceipt(c, keys, d, 'receipt_store')).kind === 'valid') {
        await c.query('ROLLBACK');
        return false;
      }
      const added = await insertReceiptRow(c, stored, slot, true);
      await c.query('COMMIT');
      if (!added) {
        logger.error({ step: 'receipt_slot_taken', security: true, correlationId: d.correlationId, decisionSeqNo: d.seqNo },
          'the decision\'s receipt slot holds a row that does not verify; no second receipt stored');
      }
      return added;
    } catch (err) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw err;
    }
  });
}

/**
 * Inserts the receipt into its slot. Inside the decision's own transaction no
 * other row can be in the slot yet (plain INSERT); repair passes
 * ifFree (ON CONFLICT DO NOTHING) and gets false when the slot was taken.
 */
export async function insertReceiptRow(c: Pool | PoolClient, stored: StoredReceipt, slotTag: string, ifFree = false): Promise<boolean> {
  const { rowCount } = await c.query(
    `INSERT INTO approval_receipts (correlation_id, decision, receipt_json, signature, key_id, slot_tag)
     VALUES ($1, $2, $3::jsonb, $4, $5, $6)${ifFree ? ' ON CONFLICT (decision_seq_no, slot_tag) DO NOTHING' : ''}`,
    [stored.receipt.correlation_id, stored.receipt.decision, JSON.stringify(stored.receipt), stored.signature, stored.receipt.key_id, slotTag],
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
export type RefusalCheck = ProofCheck;

export type ProofResult =
  /** decision: the verified decision event the receipt is for. */
  | { ok: true; receipt: ApprovalReceipt; decision: DecisionRef }
  | { ok: false; check: RefusalCheck; detail: string };

/** A decision with no receipt, as the tables describe it. Only a starting point: nothing here is trusted. */
export interface Candidate extends RunRow {
  /** A decision event in the window. Only a starting point: the decision signed is the verified one. */
  decision_seq: string;
  decision_at: Date;
  /** That event's type and hash (a stored receipt for it that verifies means there is nothing to do). */
  decision_type: 'approved' | 'rejected';
  decision_hash: string;
  decision_key_id: string;
  db_now: Date;
  /** Receipt rows name this decision (valid or junk: checked by findReceipt). */
  has_receipt_rows: boolean;
}

export interface ProveOptions {
  /** Decisions without a receipt marker (operator backfill only). */
  allowUnmarked: boolean;
  /** Decisions from before correlation binding (operator backfill only: --include-legacy). */
  allowLegacy?: boolean;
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
 * Proves one decision from the audit chain (src/audit/proof.ts, the same code
 * the executor uses) and returns the receipt to sign, or the first check it
 * failed. Nothing taken from action_runs is used unless a verified event says
 * the same; quorum_votes rows are not used at all.
 *
 *  1. The decision event: its own HMAC (event_hmac); made after correlation
 *     binding (legacy). Its neighbours in the chain only raise alerts.
 *  2. The run's one verified 'proposed' event; the row's proposer, idempotency
 *     key, tool, payload hash, catalog version, correlation_id, TTL and quorum
 *     threshold match it (proposed_event, tool_name, ..., correlation_id, ttl,
 *     quorum_threshold). Every bound event of the run names the row's correlation_id.
 *  3. The decision itself, its votes and its approvers (proveDecisionEvent:
 *     decision, quorum_votes, self_approval, approver_not_allowed, ttl).
 *  4. Where the ciphertext is still stored, it decrypts (bound to the proven
 *     proposer, idempotency key, tool and catalog) to that payload hash (payload_ciphertext).
 *  5. The receipt marker in the decision event (marker): proves signing was on.
 *     Without it (operator backfill only) the receipt is still fully proven
 *     when the proposal is bound; a legacy proposal's TTL and quorum threshold
 *     are then listed as unverified.
 */
export async function proveDecision(
  pool: Pool, ctx: RepairContext, cand: Candidate, opts: ProveOptions,
): Promise<ProofResult> {
  const r = await attempt(() => prove(pool, ctx, cand, opts));
  return r.ok ? { ok: true, ...r.value } : r;
}

function isDecisionStep(e: ChainedEvent): boolean {
  const m = metaOf(e);
  if (e.eventType === 'approved') return m['from'] === 'pending_approval' && m['to'] === 'approved';
  return e.eventType === 'rejected' && m['from'] === 'pending_approval' && m['to'] === 'rejected'
    && m['reason'] === ReasonCode.REJECTED_BY_APPROVER;
}

async function prove(pool: Pool, ctx: RepairContext, cand: Candidate, opts: ProveOptions): Promise<{ receipt: ApprovalReceipt; decision: DecisionRef }> {
  const chain = new ChainProof(pool, ctx.auditKeys, { step: 'receipt_repair', runId: cand.id });
  const cutoff = await loadBindingCutoff(pool);

  // 1. The proposal, the correlation_id of every bound event, and the lifecycle,
  //    from the verified events only: an unverified decision event (even a later
  //    one) is ignored, never signed and never in the way.
  const verified = await loadRunEvents(chain, cand.id);

  // The event that made this run a candidate, first: when it doesn't verify and no
  // other decision does, that is the reason (event_hmac); when it verifies but is
  // no approval of a pending run or rejection by an approver, so is that (decision).
  const seq = Number(cand.decision_seq);
  const found = verified.find(e => e.seqNo === seq);
  if (!found && !verified.some(e => e.eventType === 'approved' || e.eventType === 'rejected')) {
    refuse('event_hmac', `audit event #${seq} (the decision) does not verify with the audit keys`);
  }
  if (found && !isDecisionStep(found)) {
    refuse('decision', `audit event #${seq} is not an approval of a pending run or a rejection by an approver`);
  }

  const proposal = proveProposal(cand, verified, cutoff);
  requireCorrelation(verified, cand.correlation_id, cutoff);
  const life = lifecycleOf(verified);
  if (!life.ok) refuse('lifecycle', life.why);

  // 2. The decision: the verified approval, or rejection by an approver, in that lifecycle.
  const d = life.steps.find(e => e.eventType === 'approved')
    ?? life.steps.find(e => e.eventType === 'rejected' && metaOf(e)['reason'] === ReasonCode.REJECTED_BY_APPROVER);
  if (!d) refuse('decision', 'the verified audit events record no decision by an approver');
  const legacyDecision = d.seqNo <= cutoff;
  if (legacyDecision && !opts.allowLegacy) {
    refuse('legacy', `the decision (audit event #${d.seqNo}) predates correlation binding (migration 026)`);
  }

  // 3. The decision, votes and approvers.
  const decided = await proveDecisionEvent(pool, chain, ctx, proposal, verified, d, cutoff);

  // 4. The stored payload, while it still exists.
  const payloadOk = await withinBudget(pool, CIPHERTEXT_COST,
    async c => (await c.query<{ payload_encrypted: Buffer | null; payload_key_id: string | null }>(
      `SELECT ${boundedCiphertext('ar')}, ${boundedPayloadKeyId('ar')} FROM action_runs ar WHERE ar.id = $1`, [cand.id])).rows,
    ([row]) => {
      if (!row?.payload_encrypted) return true; // erased
      try {
        return rehashStoredPayload(
          ctx.payloadKeys, row.payload_key_id ?? ctx.payloadKeys.activeKeyId, row.payload_encrypted,
          makeAad(proposal.actorId, proposal.idempotencyKey, proposal.toolName, proposal.catalogVersion),
          proposal.toolName, proposal.catalogVersion,
        ) === proposal.payloadHash;
      } catch { return false; }
    });
  if (!payloadOk) refuse('payload_ciphertext', 'the stored ciphertext does not decrypt to the proposed payload');

  // 5. Marker: TTL and quorum threshold.
  const marker = markerOf(d);
  const unverified: UnverifiedReceiptField[] = [];
  if (legacyDecision) unverified.push('correlation_id');
  if (marker) {
    if (marker.ttl_expires_at !== iso(proposal.ttlExpiresAt)) refuse('ttl', 'the run TTL differs from the one recorded in the decision event');
    if (marker.quorum_threshold !== proposal.quorumThreshold) refuse('quorum_threshold', 'the run quorum threshold differs from the one recorded in the decision event');
  } else {
    if (!opts.allowUnmarked) refuse('marker', 'the decision event has no receipt marker (receipt signing was off, or the decision predates markers)');
    if (proposal.legacy) {
      unverified.push('quorum_threshold', 'ttl_expires_at');
      if (proposal.riskTier !== 3 && proposal.quorumThreshold !== 1) refuse('quorum_threshold', 'only tier-3 runs can have a quorum');
    }
  }

  const receipt = buildReceipt({
    correlationId: proposal.correlationId,
    toolName: proposal.toolName,
    catalogVersion: proposal.catalogVersion,
    payloadHash: proposal.payloadHash,
    ttlExpiresAt: proposal.ttlExpiresAt,
    quorumThreshold: proposal.quorumThreshold,
    decision: decided.decision,
    approverId: decided.approverId,
    event: { seqNo: d.seqNo, eventHash: d.eventHash, createdAt: new Date(d.createdAt) },
    // Vote order as recorded in the chain.
    ...(proposal.quorumThreshold > 1 ? { approverIds: decided.approverIds } : {}),
  }, ctx.receiptKeys.activeKeyId);
  return {
    receipt: { ...receipt, repaired_at: cand.db_now.toISOString(), ...(unverified.length > 0 ? { unverified } : {}) },
    decision: { correlationId: proposal.correlationId, decision: decided.decision, seqNo: d.seqNo, eventHash: d.eventHash, hmacKeyId: d.hmacKeyId },
  };
}

// ── Finding candidates ───────────────────────────────────────────────────────

export interface CandidateQuery {
  /** Decision time window (DB time). since null = the last RECEIPT_REPAIR_LOOKBACK_DAYS days. */
  since: Date | null;
  until: Date | null;
  /** Include decisions without a receipt marker (operator backfill only). */
  includeUnmarked: boolean;
  /** Include decisions from before correlation binding (operator backfill only). */
  includeLegacy?: boolean;
  /** Correlation IDs to leave out. */
  skip: string[];
  /** Correlation IDs to leave out while they still have receipt rows (found to have a valid receipt). */
  skipWhileReceipted?: string[];
  /** Keyset cursor: only decisions after this one. */
  after: { decidedAt: Date; id: string } | null;
  limit: number;
  /** Decisions with no receipt rows at all first (automatic repair; no cursor). */
  unreceiptedFirst?: boolean;
  /** Tests only: default RECEIPT_REPAIR_MIN_AGE_SECONDS. */
  minAgeSeconds?: number;
}

/**
 * Runs with a decision event in the window that a receipt could be signed for,
 * oldest first. Never fresher than RECEIPT_REPAIR_MIN_AGE_SECONDS: those are
 * the normal path's.
 *
 * Nothing here is trusted: the run row's state isn't used (the login can move
 * it), any matching decision event makes the run a candidate (the decision
 * signed is the verified one, found by proveDecision), and receipt rows don't
 * exclude a run (a junk row doesn't count: callers check with findReceipt).
 */
export async function findCandidates(pool: Pool, q: CandidateQuery): Promise<Candidate[]> {
  const { rows } = await pool.query<Candidate>(
    `SELECT ar.id, ar.correlation_id, ar.actor_id, ar.idempotency_key, ar.tool_name,
            ${boundedText('catalog_version', SIZE_LIMITS.catalogVersionBytes, 'ar')},
            ar.action_class, ar.risk_tier, ar.payload_hash,
            ar.ttl_expires_at, ar.quorum_threshold,
            ev.seq_no AS decision_seq, ev.created_at AS decision_at, ev.event_type AS decision_type, ev.event_hash AS decision_hash,
            ${eventKeyIdColumn('ev', 'decision_key_id')}, clock_timestamp() AS db_now,
            EXISTS (SELECT 1 FROM approval_receipts r WHERE r.correlation_id = ar.correlation_id) AS has_receipt_rows
       FROM action_runs ar
       CROSS JOIN LATERAL (
         SELECT seq_no, created_at, event_type, event_hash, hmac_key_id, byte_size
           FROM audit_events
          WHERE action_run_id = ar.id AND event_type IN ('approved', 'rejected')
            AND (event_type = 'approved' OR metadata->>'reason' = $5)
            AND ($6::boolean OR metadata ? 'receipt')
            -- Decisions from before correlation binding (migration 026): only with --include-legacy.
            AND ($11::boolean OR seq_no > (SELECT seq_no FROM audit_binding_cutoff WHERE id = 1))
            AND created_at >= COALESCE($1::timestamptz, clock_timestamp() - make_interval(days => $2))
            AND created_at <  LEAST(COALESCE($3::timestamptz, 'infinity'::timestamptz),
                                    clock_timestamp() - make_interval(secs => $4))
          ORDER BY seq_no
          LIMIT 1
       ) ev
      WHERE NOT (ar.correlation_id::text = ANY($7::text[]))
        AND NOT (ar.correlation_id::text = ANY($13::text[])
                 AND EXISTS (SELECT 1 FROM approval_receipts r WHERE r.correlation_id = ar.correlation_id))
        AND ($8::timestamptz IS NULL OR (ev.created_at, ar.id::text) > ($8::timestamptz, $9::text))
      ORDER BY CASE WHEN $12::boolean THEN EXISTS (SELECT 1 FROM approval_receipts r WHERE r.correlation_id = ar.correlation_id) END,
               ev.created_at, ar.id::text
      LIMIT $10`,
    [q.since, RECEIPT_REPAIR_LOOKBACK_DAYS, q.until, q.minAgeSeconds ?? RECEIPT_REPAIR_MIN_AGE_SECONDS, ReasonCode.REJECTED_BY_APPROVER,
      q.includeUnmarked, q.skip, q.after?.decidedAt ?? null, q.after?.id ?? null, q.limit, q.includeLegacy ?? false,
      q.unreceiptedFirst ?? false, q.skipWhileReceipted ?? []],
  );
  return rows.map(r => ({ ...r, quorum_threshold: Number(r.quorum_threshold), risk_tier: Number(r.risk_tier) }));
}

/** The decision event a candidate was found by (unverified: only for looking up stored receipts). */
function candidateDecision(c: Candidate): DecisionRef {
  return { correlationId: c.correlation_id, decision: c.decision_type, seqNo: Number(c.decision_seq), eventHash: c.decision_hash, hmacKeyId: c.decision_key_id };
}

export const repairKeys = (ctx: RepairContext): ReceiptKeys => ({ receipt: ctx.receiptKeys, audit: ctx.auditKeys });

/** Does the verified decision of this candidate already have a receipt that verifies? (Cheap when it has no rows.) */
export async function hasValidReceipt(pool: Pool, ctx: RepairContext, c: Candidate, d: DecisionRef): Promise<boolean> {
  if (!c.has_receipt_rows) return false;
  return (await findReceipt(pool, repairKeys(ctx), d, 'receipt_repair')).kind === 'valid';
}

// ── Automatic repair (startup and sweeper) ───────────────────────────────────

/** Per process: refusals are logged once and not retried; errors are retried after a while. */
const refused = new Set<string>();
const retryAt = new Map<string, number>();
/**
 * Per process: decisions found to have a valid receipt (correlation_id -> when
 * to forget it). Skipped only while they still have receipt rows: the login
 * can't delete receipts, but the owner can, and a decision with none left is a
 * gap again.
 */
const done = new Map<string, number>();

/** Test-only: forget refusals and errors seen by this process. */
export function resetRepairMemory_TEST_ONLY(): void { refused.clear(); retryAt.clear(); done.clear(); }

/** What one repair call did. */
export interface RepairStats {
  /** Decisions looked at (at most batchSize; fewer means there were no more). */
  examined: number;
  /** Receipts this call stored (another instance may store the rest). */
  stored: number;
}

/**
 * Signs the missing receipts of recent, marked decisions, up to batchSize per
 * call. "Missing" means no stored receipt verifies: a junk row in the table
 * doesn't count (migration 027). Decisions with no receipt rows at all come first.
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
  for (const [id, at] of done) if (at <= now) done.delete(id);

  const candidates = await findCandidates(pool, {
    since: null, until: null, includeUnmarked: false,
    skip: [...refused, ...retryAt.keys()], skipWhileReceipted: [...done.keys()], after: null, limit: batchSize, unreceiptedFirst: true,
    ...(opts.minAgeSeconds !== undefined ? { minAgeSeconds: opts.minAgeSeconds } : {}),
  });
  let stored = 0;
  for (const c of candidates) {
    try {
      // Cheap first: a stored receipt for this decision event that verifies with
      // our keys was signed by a gateway after proving it.
      if (c.has_receipt_rows && (await findReceipt(pool, repairKeys(ctx), candidateDecision(c), 'receipt_repair')).kind === 'valid') {
        done.set(c.correlation_id, now + RECEIPT_REPAIR_LOOKBACK_DAYS * 86_400_000);
        continue;
      }
      const proof = await proveDecision(pool, ctx, c, { allowUnmarked: false });
      if (!proof.ok) {
        refused.add(c.correlation_id);
        logger.error({ step: 'receipt_repair_refused', security: true, correlationId: c.correlation_id, check: proof.check, detail: proof.detail },
          'receipt repair refused: the decision could not be proven from the audit log; no receipt signed');
        continue;
      }
      if (await hasValidReceipt(pool, ctx, c, proof.decision)) {
        done.set(c.correlation_id, now + RECEIPT_REPAIR_LOOKBACK_DAYS * 86_400_000);
        continue;
      }
      if (await insertReceipt(pool, signReceipt(proof.receipt, ctx.receiptKeys), repairKeys(ctx), proof.decision)) {
        stored++;
        logger.info({ step: 'receipt_repaired', correlationId: c.correlation_id }, 'missing approval receipt created');
      }
      done.set(c.correlation_id, now + RECEIPT_REPAIR_LOOKBACK_DAYS * 86_400_000);
    } catch (err) {
      if (isUnavailableError(err)) throw err;
      retryAt.set(c.correlation_id, now + RETRY_AFTER_ERROR_MS);
      logger.error({ step: 'receipt_repair_failed', correlationId: c.correlation_id, err },
        'receipt repair: could not process a decision; skipping it for now');
    }
  }
  return { examined: candidates.length, stored };
}
