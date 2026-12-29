import type { Pool, PoolClient } from 'pg';
import { createPublicKey, createPrivateKey, sign } from 'node:crypto';
import type { GatewayConfig, KeyRing } from '../config';
import type { StoredReceipt, ApprovalReceipt } from '../receipt/types';
import type { ReceiptKeyPair } from '../receipt/signer';
import { batchFlush } from '../audit/writer';
import { TERMINAL_STATES } from '../state-machine/machine';
import { canonicalize } from '../audit/canonical';
import { chainedEventFromRow, eventHashProblem, isoOrNull, UNREADABLE_TIME } from '../audit/chain';
import { alertUnverified } from '../audit/alerts';
import { SafeMessageError } from '../logging/safeError';
import { ServiceUnavailableError, withClient } from '../db/pool';

// ---------------------------------------------------------------------------
// Bundle types (exported for CLI and route use)
// ---------------------------------------------------------------------------

export interface BundleAuditEvent {
  seq_no: number;
  event_type: string;
  actor_id: string | null;
  tool_name: string;
  payload_hash: string;
  meta: unknown | null;
  prev_event_hash: string;
  event_hash: string;
  created_at: string;
  hash_version: number;
  /**
   * Set when the gateway could not verify the event with its audit key (HMAC,
   * key ID or hash version wrong, or a stored value it can't read). It was not
   * written by the gateway; it stays in the window so the links can be checked.
   */
  unverified?: true;
  /** The metadata could not be represented in the bundle (meta is null). */
  meta_omitted?: true;
}

export interface EvidenceRun {
  correlation_id: string;
  tool_name: string;
  action_class: string;
  actor_id: string;
  catalog_version: string | null;
  risk_tier: number;
  current_state: string;
  payload_hash: string;
  ttl_expires_at: string | null;
  approved_by: string | null;
  execution_result: unknown | null;
  /** The stored execution result could not be represented in the bundle (execution_result is null). */
  execution_result_omitted?: true;
  receipt: StoredReceipt | null;
  /** The stored receipt could not be represented in the bundle (receipt is null). */
  receipt_omitted?: true;
  /** Full global chain window: all events in [max(1, first_own_seq−1) .. last_own_seq], including
   *  events from other concurrent runs interleaved in the global sequence. */
  audit_events: BundleAuditEvent[];
  /** seq_nos in audit_events that belong to THIS run (ordered ascending). Used by the verifier to
   *  confirm the run's own events appear as a subsequence of the full chain window. */
  run_seq_nos: number[];
  /**
   * Quorum runs only (quorum_threshold > 1): all individual votes cast during quorum accumulation,
   * in vote order. Each entry corresponds to a quorum_vote audit event in audit_events.
   * Absent for single-approver runs.
   */
  quorum_votes?: Array<{
    approver_id: string;
    voted_at: string;
    via: 'ui' | 'slack' | null;
    seq_no: number;
  }>;
}

export interface EmbeddedKey {
  key_id: string;
  spki_pem: string;
}

export interface EvidenceBundle {
  v: 1;
  bundle_kind: 'single_run' | 'agent_range';
  exported_at: string;
  /** key_id of the Ed25519 key used to sign the bundle; null when signing not configured. */
  key_id: string | null;
  runs: EvidenceRun[];
  embedded_keys: EmbeddedKey[];
  /** Ed25519 signature over canonicalize({v,bundle_kind,exported_at,key_id,runs,embedded_keys}). */
  signature: string | null;
}

/**
 * Signs the bundle body (everything except the `signature` field itself) using
 * the active key in `keyRing`. Returns the base64url signature string.
 * Exported so tests can produce signed bundles without going through the HTTP layer.
 */
export function signBundle(
  body: Omit<EvidenceBundle, 'signature'>,
  keyRing: KeyRing<ReceiptKeyPair>,
): string {
  const keyId = keyRing.activeKeyId;
  const pair = keyRing.keys.get(keyId);
  if (!pair) throw new SafeMessageError('bundle signer: key ID not in key ring', { keyId });
  const privKey = createPrivateKey({ key: pair.privateKey, format: 'der', type: 'pkcs8' });
  const sigBuf = sign(null, Buffer.from(canonicalize(body)), privKey);
  return sigBuf.toString('base64url');
}

// ---------------------------------------------------------------------------
// DB row shapes
// ---------------------------------------------------------------------------

interface RunDbRow {
  id: string;
  correlation_id: string;
  tool_name: string;
  action_class: string;
  actor_id: string;
  catalog_version: string | null;
  risk_tier: number;
  current_state: string;
  payload_hash: string;
  ttl_expires_at: Date | null;
  approved_by: string | null;
  execution_result: unknown | null;
  quorum_threshold: number;
}

interface QuorumVoteDbRow {
  action_run_id: string;
  approver_id: string;
  via: 'ui' | 'slack' | null;
  voted_at: Date;
  seq_no: string | null;
}

/** SELECT * from audit_events, as node-postgres returns it. */
type AuditEventDbRow = Parameters<typeof chainedEventFromRow>[0] & { action_run_id: string };

interface ReceiptDbRow {
  correlation_id: string;
  receipt_json: ApprovalReceipt;
  signature: string;
}

// ---------------------------------------------------------------------------
// Service interface
// ---------------------------------------------------------------------------

export interface EvidenceService {
  getRunEvidence(correlationId: string, exporterId: string): Promise<EvidenceBundle | null | 'not_terminal'>;
  getAgentEvidence(actorId: string, from: Date, to: Date, exporterId: string): Promise<EvidenceBundle | 'no_runs' | 'too_many_runs'>;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function buildEmbeddedKeys(config: GatewayConfig): EmbeddedKey[] {
  if (!config.receiptSigningKeys) return [];
  return Array.from(config.receiptSigningKeys.keys.entries()).map(([id, pair]) => {
    const spki_pem = createPublicKey({ key: pair.publicKey, format: 'der', type: 'spki' })
      .export({ type: 'spki', format: 'pem' }) as string;
    return { key_id: id, spki_pem };
  });
}

/** Depth of an event object inside the signed bundle body: body > runs > run > audit_events > event. */
const BUNDLE_EVENT_DEPTH = 4;
/** Depth of a run's fields (execution_result, receipt) inside the bundle body. */
const BUNDLE_RUN_FIELD_DEPTH = 3;

/** True if `v` can be canonicalized (and so signed) at `depth` inside the bundle. Never throws. */
function representable(v: unknown, depth: number): boolean {
  try {
    canonicalize(v, depth);
    return true;
  } catch {
    return false;
  }
}

const text = (v: unknown): string => (typeof v === 'string' ? v : String(v));

/**
 * One audit_events row as a bundle event. Total: whatever the row holds, this
 * returns an event the bundle can be signed with. An event that doesn't verify
 * with the audit key (or can't be read) is marked unverified; a value that
 * can't be represented is left out (meta null, meta_omitted).
 */
export function bundleEventFromRow(r: Parameters<typeof chainedEventFromRow>[0], auditKeys: KeyRing<string>): BundleAuditEvent {
  const e = chainedEventFromRow(r);
  const unverified = eventHashProblem(e, auditKeys) !== null;
  const meta = r.metadata ?? null;
  const metaOk = representable(meta, BUNDLE_EVENT_DEPTH + 1);
  return {
    seq_no: e.seqNo,
    event_type: text(r.event_type),
    actor_id: typeof r.actor_id === 'string' ? r.actor_id : null,
    tool_name: text(r.tool_name),
    payload_hash: text(r.payload_hash),
    meta: metaOk ? meta : null,
    prev_event_hash: text(r.prev_event_hash),
    event_hash: text(r.event_hash),
    created_at: e.createdAt,
    hash_version: Number.isSafeInteger(r.hash_version) ? r.hash_version : 0,
    ...(unverified ? { unverified: true as const } : {}),
    ...(metaOk ? {} : { meta_omitted: true as const }),
  };
}

interface RunWindow {
  window: BundleAuditEvent[];
  ownSeqNos: number[];
}

async function fetchAuditEvents(
  pool: Pool,
  runIds: string[],
  auditKeys: KeyRing<string>,
): Promise<Map<string, RunWindow>> {
  if (runIds.length === 0) return new Map();
  const ph = runIds.map((_, i) => `$${i + 1}`).join(',');

  // Step 1: get own events to establish per-run seq_no ranges
  const { rows: ownRows } = await pool.query<AuditEventDbRow>(
    `SELECT action_run_id, seq_no, event_type, actor_id, tool_name, payload_hash,
            metadata, prev_event_hash, event_hash, created_at, hash_version
     FROM audit_events
     WHERE action_run_id = ANY(ARRAY[${ph}]::uuid[])
     ORDER BY seq_no ASC`,
    runIds,
  );

  const rangeByRun = new Map<string, { min: number; max: number; ownSeqNos: number[] }>();
  for (const r of ownRows) {
    const seqNo = Number(r.seq_no);
    const ex = rangeByRun.get(r.action_run_id);
    if (ex) {
      ex.min = Math.min(ex.min, seqNo);
      ex.max = Math.max(ex.max, seqNo);
      ex.ownSeqNos.push(seqNo);
    } else {
      rangeByRun.set(r.action_run_id, { min: seqNo, max: seqNo, ownSeqNos: [seqNo] });
    }
  }

  if (rangeByRun.size === 0) {
    return new Map(runIds.map(id => [id, { window: [], ownSeqNos: [] }]));
  }

  // Step 2: build per-run window ranges [max(1, min−1) .. max] and merge overlapping ones
  const ranges: Array<{ min: number; max: number }> = [];
  for (const { min, max } of rangeByRun.values()) {
    ranges.push({ min: Math.max(1, min - 1), max });
  }
  ranges.sort((a, b) => a.min - b.min);
  const merged: Array<{ min: number; max: number }> = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r.min <= last.max + 1) {
      last.max = Math.max(last.max, r.max);
    } else {
      merged.push({ ...r });
    }
  }

  // Step 3: fetch all window events in one query using OR-based ranges
  const params: number[] = [];
  const conditions: string[] = [];
  for (const r of merged) {
    params.push(r.min, r.max);
    conditions.push(`(seq_no BETWEEN $${params.length - 1} AND $${params.length})`);
  }

  const { rows: windowRows } = await pool.query<AuditEventDbRow>(
    `SELECT *
     FROM audit_events
     WHERE ${conditions.join(' OR ')}
     ORDER BY seq_no ASC`,
    params,
  );

  const toEvent = (r: AuditEventDbRow): BundleAuditEvent => {
    const ev = bundleEventFromRow(r, auditKeys);
    if (ev.unverified) {
      const e = chainedEventFromRow(r);
      alertUnverified('evidence_export', e, eventHashProblem(e, auditKeys) ?? 'unverified', r.action_run_id ?? undefined);
    }
    return ev;
  };

  const allWindowEvents = windowRows.map(toEvent);

  // Step 4: slice the global window rows into per-run windows
  const result = new Map<string, RunWindow>();
  for (const runId of runIds) {
    const rangeInfo = rangeByRun.get(runId);
    if (!rangeInfo) {
      result.set(runId, { window: [], ownSeqNos: [] });
      continue;
    }
    const windowMin = Math.max(1, rangeInfo.min - 1);
    const windowMax = rangeInfo.max;
    result.set(runId, {
      window: allWindowEvents.filter(e => e.seq_no >= windowMin && e.seq_no <= windowMax),
      ownSeqNos: rangeInfo.ownSeqNos,
    });
  }
  return result;
}

async function fetchQuorumVotes(
  pool: Pool,
  runIds: string[],
): Promise<Map<string, QuorumVoteDbRow[]>> {
  if (runIds.length === 0) return new Map();
  const ph = runIds.map((_, i) => `$${i + 1}`).join(',');
  // LEFT JOIN quorum_votes with the audit_events quorum_vote entry for the seq_no.
  // We match on (action_run_id, approver_id) and event_type='quorum_vote'.
  const { rows } = await pool.query<QuorumVoteDbRow>(
    `SELECT qv.action_run_id, qv.approver_id, qv.via, qv.voted_at,
            ae.seq_no
     FROM quorum_votes qv
     LEFT JOIN audit_events ae ON ae.action_run_id = qv.action_run_id
                               AND ae.event_type = 'quorum_vote'
                               AND ae.metadata->>'approver_id' = qv.approver_id
     WHERE qv.action_run_id = ANY(ARRAY[${ph}]::uuid[])
     ORDER BY qv.voted_at ASC`,
    runIds,
  );
  const result = new Map<string, QuorumVoteDbRow[]>();
  for (const r of rows) {
    const existing = result.get(r.action_run_id);
    if (existing) {
      existing.push(r);
    } else {
      result.set(r.action_run_id, [r]);
    }
  }
  return result;
}

async function fetchReceipts(
  pool: Pool,
  correlationIds: string[],
): Promise<Map<string, StoredReceipt>> {
  if (correlationIds.length === 0) return new Map();
  const placeholders = correlationIds.map((_, i) => `$${i + 1}`).join(',');
  const { rows } = await pool.query<ReceiptDbRow>(
    `SELECT correlation_id, receipt_json, signature
     FROM approval_receipts
     WHERE correlation_id = ANY(ARRAY[${placeholders}])`,
    correlationIds,
  );
  const result = new Map<string, StoredReceipt>();
  for (const r of rows) {
    result.set(r.correlation_id, { receipt: r.receipt_json, signature: r.signature });
  }
  return result;
}

function buildEvidenceRun(
  run: RunDbRow,
  auditWindow: BundleAuditEvent[],
  ownSeqNos: number[],
  receipt: StoredReceipt | null,
  quorumVoteRows?: QuorumVoteDbRow[],
): EvidenceRun {
  const base: EvidenceRun = {
    correlation_id: run.correlation_id,
    tool_name: run.tool_name,
    action_class: run.action_class,
    actor_id: run.actor_id,
    catalog_version: run.catalog_version,
    risk_tier: run.risk_tier,
    current_state: run.current_state,
    payload_hash: run.payload_hash,
    ttl_expires_at: run.ttl_expires_at === null ? null : (isoOrNull(run.ttl_expires_at) ?? UNREADABLE_TIME),
    approved_by: run.approved_by,
    execution_result: null,
    receipt: null,
    audit_events: auditWindow,
    run_seq_nos: ownSeqNos,
  };
  // The run row and the receipt are writable by the gateway's role: a value there that
  // can't be signed is left out (and flagged), never allowed to break the export.
  const result = run.execution_result ?? null;
  if (representable(result, BUNDLE_RUN_FIELD_DEPTH)) base.execution_result = result;
  else base.execution_result_omitted = true;
  if (representable(receipt, BUNDLE_RUN_FIELD_DEPTH)) base.receipt = receipt;
  else base.receipt_omitted = true;
  if (run.quorum_threshold > 1 && quorumVoteRows && quorumVoteRows.length > 0) {
    base.quorum_votes = quorumVoteRows.map(v => ({
      approver_id: v.approver_id,
      voted_at: isoOrNull(v.voted_at) ?? UNREADABLE_TIME,
      via: v.via,
      seq_no: v.seq_no !== null ? Number(v.seq_no) : 0,
    }));
  }
  return base;
}

/**
 * Writes the evidence_exported audit events for one export. Fails closed: if
 * they can't be written, the export is refused with ServiceUnavailableError
 * (503 + Retry-After) and no bundle leaves the gateway unrecorded.
 */
async function appendEvidenceExportedEvents(
  pool: Pool,
  config: GatewayConfig,
  runs: RunDbRow[],
  bundleKind: 'single_run' | 'agent_range',
  exporterId: string,
): Promise<void> {
  if (runs.length === 0) return;
  try {
    await withClient(pool, async (client: PoolClient) => {
      try {
        await client.query('BEGIN');
        await batchFlush(
          client,
          runs.map(run => ({
            actionRunId: run.id,
            correlationId: run.correlation_id,
            eventType: 'evidence_exported',
            actorId: exporterId,
            toolName: run.tool_name,
            payloadHash: run.payload_hash,
            metadata: { bundle_kind: bundleKind, run_count: runs.length },
          })),
          config.auditHmacKeys,
        );
        await client.query('COMMIT');
      } catch (err) {
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        throw err;
      }
    });
  } catch (err) {
    throw new ServiceUnavailableError('evidence export refused: the evidence_exported audit write failed', err);
  }
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

export function createEvidenceService(pool: Pool, config: GatewayConfig): EvidenceService {
  const embeddedKeys = buildEmbeddedKeys(config);

  return {
    async getRunEvidence(correlationId, exporterId) {
      const { rows } = await pool.query<RunDbRow>(
        `SELECT id, correlation_id, tool_name, action_class, actor_id, catalog_version,
                risk_tier, current_state, payload_hash, ttl_expires_at, approved_by,
                execution_result, quorum_threshold
         FROM action_runs
         WHERE correlation_id = $1`,
        [correlationId],
      );
      const run = rows[0];
      if (!run) return null;
      if (!(TERMINAL_STATES as ReadonlySet<string>).has(run.current_state)) return 'not_terminal';

      const [auditMap, receiptMap, quorumVotesMap] = await Promise.all([
        fetchAuditEvents(pool, [run.id], config.auditHmacKeys),
        fetchReceipts(pool, [run.correlation_id]),
        run.quorum_threshold > 1 ? fetchQuorumVotes(pool, [run.id]) : Promise.resolve(new Map<string, QuorumVoteDbRow[]>()),
      ]);

      const auditResult = auditMap.get(run.id) ?? { window: [], ownSeqNos: [] };
      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'single_run',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs: [buildEvidenceRun(run, auditResult.window, auditResult.ownSeqNos, receiptMap.get(run.correlation_id) ?? null, quorumVotesMap.get(run.id))],
        embedded_keys: embeddedKeys,
        signature: null,
      };
      if (config.receiptSigningKeys) {
        bundle.key_id = config.receiptSigningKeys.activeKeyId;
        bundle.signature = signBundle(
          { v: bundle.v, bundle_kind: bundle.bundle_kind, exported_at: bundle.exported_at,
            key_id: bundle.key_id, runs: bundle.runs, embedded_keys: bundle.embedded_keys },
          config.receiptSigningKeys,
        );
      }

      await appendEvidenceExportedEvents(pool, config, [run], 'single_run', exporterId);

      return bundle;
    },

    async getAgentEvidence(actorId, from, to, exporterId) {
      const MAX_RUNS = 500;
      const { rows } = await pool.query<RunDbRow>(
        `SELECT id, correlation_id, tool_name, action_class, actor_id, catalog_version,
                risk_tier, current_state, payload_hash, ttl_expires_at, approved_by,
                execution_result, quorum_threshold
         FROM action_runs
         WHERE actor_id = $1
           AND created_at >= $2
           AND created_at < $3
         ORDER BY created_at ASC, id ASC
         LIMIT $4`,
        [actorId, from, to, MAX_RUNS + 1],
      );

      if (rows.length === 0) return 'no_runs';
      if (rows.length > MAX_RUNS) return 'too_many_runs';

      const quorumRunIds = rows.filter(r => r.quorum_threshold > 1).map(r => r.id);
      const [auditMap, receiptMap, quorumVotesMap] = await Promise.all([
        fetchAuditEvents(pool, rows.map(r => r.id), config.auditHmacKeys),
        fetchReceipts(pool, rows.map(r => r.correlation_id)),
        quorumRunIds.length > 0 ? fetchQuorumVotes(pool, quorumRunIds) : Promise.resolve(new Map<string, QuorumVoteDbRow[]>()),
      ]);

      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'agent_range',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs: rows.map(run => {
          const ar = auditMap.get(run.id) ?? { window: [], ownSeqNos: [] };
          return buildEvidenceRun(run, ar.window, ar.ownSeqNos, receiptMap.get(run.correlation_id) ?? null, quorumVotesMap.get(run.id));
        }),
        embedded_keys: embeddedKeys,
        signature: null,
      };
      if (config.receiptSigningKeys) {
        bundle.key_id = config.receiptSigningKeys.activeKeyId;
        bundle.signature = signBundle(
          { v: bundle.v, bundle_kind: bundle.bundle_kind, exported_at: bundle.exported_at,
            key_id: bundle.key_id, runs: bundle.runs, embedded_keys: bundle.embedded_keys },
          config.receiptSigningKeys,
        );
      }

      await appendEvidenceExportedEvents(pool, config, rows, 'agent_range', exporterId);

      return bundle;
    },
  };
}
