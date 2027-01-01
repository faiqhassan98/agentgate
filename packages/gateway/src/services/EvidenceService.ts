import type { Pool, PoolClient } from 'pg';
import { createPublicKey, createPrivateKey, sign } from 'node:crypto';
import type { GatewayConfig, KeyRing } from '../config';
import type { StoredReceipt } from '../receipt/types';
import { findReceipt, receiptKeysOf } from '../receipt/repair';
import {
  attempt, ChainProof, loadBindingCutoff, metaOf, PROOF_EVENT_TYPES, reportRowMismatch, reportUnproven, viewRun, VIEW_ROW_COLUMNS,
  type RunView, type ViewRow,
} from '../audit/proof';
import type { ChainedEvent } from '../audit/chain';
import type { ReceiptKeyPair } from '../receipt/signer';
import { batchFlush } from '../audit/writer';
import { TERMINAL_STATES } from '../state-machine/machine';
import { canonicalizable, canonicalizeTo, resultHash } from '../audit/canonical';
import { chainedEventFromRow, eventHashProblem, isoOrNull, UNREADABLE_TIME } from '../audit/chain';
import { UnverifiedAlerts } from '../audit/alerts';
import { SafeMessageError } from '../logging/safeError';
import { ServiceUnavailableError, withClient } from '../db/pool';
import { bundleBytes } from './bundleBytes';
import { checkProposals } from '../audit/proposals';
import { forEachEvent, forEachEventOfRuns, readCost } from '../audit/eventReads';
import { withinBudget } from '../db/byteBudget';
import { throwIfAbandoned } from '../db/readAbort';
import { boundedExecutionResult, eventKeyIdColumn } from '../db/sizeLimits';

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
  /**
   * The metadata is not in the bundle (meta is null): it could not be represented, or
   * (meta_omitted_reason 'unverified_budget') the bundle's unverified events already
   * carry UNVERIFIED_META_BUDGET_BYTES of it.
   */
  meta_omitted?: true;
  meta_omitted_reason?: 'unverified_budget';
}

/** Audit events that name a run but that the gateway could not verify. They prove nothing and are used for nothing. */
export interface UnverifiedEvents {
  count: number;
  /** Of those, signed under a key id this gateway does not hold: they may be genuine events under a missing key. */
  unknown_key_id: number;
  /** The first ones' seq_nos (at most UNVERIFIED_LISTED). */
  seq_nos: number[];
}

/** Agent exports: runs recorded for the agent in the time range that are NOT in the bundle, because their audit events do not prove them. */
export interface ExcludedRuns {
  count: number;
  /** The first 'proposed' event does not verify, or there is none: not written by the gateway (or see unknown_key_id). */
  unverified_proposal: number;
  /** Of those, the event is under a key id this gateway does not hold: the run may be genuine, under a missing key. */
  unknown_key_id: number;
  /** The proposal verifies, but the run's events do not prove the run as recorded. */
  unproven: number;
  /** Of the unknown_key_id ones, the first (at most UNVERIFIED_LISTED). Rows shown to be no run are counted, not named: their ids are whatever was inserted. */
  unknown_key_correlation_ids: string[];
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
  /** Stored receipts name the decision, but none verifies with the gateway's keys (receipt is null). */
  receipt_invalid?: true;
  /**
   * The row's execution_result doesn't match the hash in the run's HMAC'd 'executed'
   * event (or the event predates result hashes): it is left out (execution_result is null).
   */
  execution_result_unverified?: true;
  /** Full global chain window: all events in [max(1, first_own_seq−1) .. last_proof_seq], including events from
   *  other concurrent runs interleaved in the global sequence. Its end is the run's last verified proof event
   *  (PROOF_EVENT_TYPES); other events naming the run, verified or not (views, records of earlier exports, late
   *  idempotency mismatches, junk), extend it only up to UNVERIFIED_REACH past that one. */
  audit_events: BundleAuditEvent[];
  /** seq_nos in audit_events of the events naming THIS run (ordered ascending), including those marked
   *  unverified there. Used by the verifier to confirm the run's own events appear as a subsequence of
   *  the full chain window. */
  run_seq_nos: number[];
  /** Set when audit events naming this run failed verification (inside or outside the window). */
  unverified_events?: UnverifiedEvents;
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
  /** Agent exports only, and only when runs were left out. Signed with the rest when present. */
  excluded_runs?: ExcludedRuns;
  /** Ed25519 signature over canonicalize({v,bundle_kind,exported_at,key_id,runs,embedded_keys[,excluded_runs]}). */
  signature: string | null;
}

/** Runs in one agent export (runs with a verified proposal). */
const MAX_AGENT_RUNS = 500;
const AGENT_WALK_PAGE = 1000;
/**
 * Events in one agent export, counted once per run window they are in (the bundle holds each
 * window in full, so overlapping ones repeat events). Above it an export of more than one run is
 * refused before any window event is loaded. One run is never refused.
 */
export const MAX_AGENT_WINDOW_COPIES = 100_000;

/** Metadata of unverified events carried per bundle, in total (counted once per run window it is in). */
export const UNVERIFIED_META_BUDGET_BYTES = 1024 * 1024;
/** Seq_nos and correlation ids listed; the rest are counted. */
export const UNVERIFIED_LISTED = 20;
/**
 * A run's window reaches over other events naming it up to this many seqs after its last
 * verified proof event. Bounded: one junk event naming an old run, a late idempotency mismatch
 * or the record of an earlier export must not make its bundle span the whole chain since then.
 * Verified ones further away stay in the audit log only; unverified ones are also counted and
 * listed in unverified_events.
 */
export const UNVERIFIED_REACH = 20;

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
  const sigBuf = sign(null, bundleBytes(body), privKey);
  return sigBuf.toString('base64url');
}

// ---------------------------------------------------------------------------
// DB row shapes
// ---------------------------------------------------------------------------

/** SELECT * from audit_events, as node-postgres returns it. */
type AuditEventDbRow = Parameters<typeof chainedEventFromRow>[0] & { action_run_id: string };


// ---------------------------------------------------------------------------
// Service interface
// ---------------------------------------------------------------------------

/** Every run recorded for the agent in the range was left out: there is no bundle, but this says so. */
export interface NoProvenRuns { excluded_runs: ExcludedRuns }

export interface EvidenceService {
  /** 'unverified': the run can't be proven from its HMAC-verified audit events (AUDIT_PROOF_FAILED). */
  getRunEvidence(correlationId: string, exporterId: string): Promise<EvidenceBundle | null | 'not_terminal' | 'unverified'>;
  /** 'too_large': more than one run, and their windows hold over MAX_AGENT_WINDOW_COPIES events. Nothing is exported or recorded. */
  getAgentEvidence(actorId: string, from: Date, to: Date, exporterId: string): Promise<EvidenceBundle | 'no_runs' | 'too_many_runs' | 'too_large' | NoProvenRuns>;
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

/** Length of canonicalize(v) at `depth` in the bundle, or null if it can't be canonicalized (and so signed). Never throws. */
function canonicalLength(v: unknown, depth: number): number | null {
  let n = 0;
  try {
    canonicalizeTo(v, piece => { n += piece.length; }, depth);
    return n;
  } catch {
    return null;
  }
}

const text = (v: unknown): string => (typeof v === 'string' ? v : String(v));

/**
 * One audit_events row as a bundle event. Total: whatever the row holds, this
 * returns an event the bundle can be signed with. An event that doesn't verify
 * with the audit key (or can't be read) is marked unverified; a value that
 * can't be represented is left out (meta null, meta_omitted). `keepUnverifiedMeta`
 * decides whether an unverified event's metadata of the given size is carried.
 */
export function bundleEventFromRow(
  r: Parameters<typeof chainedEventFromRow>[0], auditKeys: KeyRing<string>, keepUnverifiedMeta: (size: number) => boolean = () => true,
): BundleAuditEvent {
  const e = chainedEventFromRow(r);
  const unverified = eventHashProblem(e, auditKeys) !== null;
  const meta = r.metadata ?? null;
  const size = canonicalLength(meta, BUNDLE_EVENT_DEPTH + 1);
  const overBudget = size !== null && meta !== null && unverified && !keepUnverifiedMeta(size);
  const metaOk = size !== null && !overBudget;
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
    ...(overBudget ? { meta_omitted_reason: 'unverified_budget' as const } : {}),
  };
}

interface RunWindow {
  /** The window's first and last seq_no (null: no verified event). */
  range: { min: number; max: number } | null;
  window: BundleAuditEvent[];
  /** Seq_nos of the events in the window that name the run, unverified ones included. */
  ownSeqNos: number[];
  /** Its verified events of the types a proof reads, without their payloads. */
  own: ChainedEvent[];
  unverified: UnverifiedEvents | null;
}

/** First index in `events` (ascending seq_no) at or after `seq`. */
function firstAt(events: readonly BundleAuditEvent[], seq: number): number {
  let lo = 0;
  let hi = events.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (events[mid]!.seq_no < seq) lo = mid + 1; else hi = mid;
  }
  return lo;
}

/**
 * Each run's own events, and with them where its chain window is, read page by page
 * (src/audit/eventReads.ts). Only verified events decide what is said about a run. The
 * window starts one event before the first of them and ends at the last one of a proof type,
 * or at any event naming the run up to UNVERIFIED_REACH past it. Events naming a run that
 * don't verify are counted (UnverifiedEvents). The window's events are loaded apart (loadWindows).
 * `alerts`: the export's, so the first few unverified events are reported one by one and
 * the rest as one count; the caller finishes it.
 */
async function locateWindows(
  pool: Pool,
  runIds: string[],
  auditKeys: KeyRing<string>,
  alerts: UnverifiedAlerts,
): Promise<Map<string, RunWindow>> {
  const result = new Map<string, RunWindow>(runIds.map(id => [id, { range: null, window: [], ownSeqNos: [], own: [], unverified: null }]));
  if (runIds.length === 0) return result;
  // The runs' own events (ascending), and with them each window [max(1, first−1) .. last proof event, and a little further].
  const proofTypes = new Set(PROOF_EVENT_TYPES);
  const lastProof = new Map<string, number>();
  await forEachEventOfRuns<AuditEventDbRow>(pool, runIds, page => {
    for (const r of page) {
      const w = result.get(r.action_run_id);
      if (!w) continue;
      const e = chainedEventFromRow(r);
      const why = eventHashProblem(e, auditKeys);
      if (why === null) w.range ??= { min: Math.max(1, e.seqNo - 1), max: e.seqNo };
      if (why === null && proofTypes.has(e.eventType)) {
        w.range!.max = e.seqNo;
        lastProof.set(r.action_run_id, e.seqNo);
        w.own.push({ ...e, payloadRedacted: undefined });
        continue;
      }
      // Anything else naming the run, verified or not: in the window only close to its last proof event.
      const last = lastProof.get(r.action_run_id);
      if (w.range && last !== undefined && e.seqNo - last <= UNVERIFIED_REACH) w.range.max = e.seqNo;
      if (why === null) continue;
      alerts.add(e, why);
      const u = (w.unverified ??= { count: 0, unknown_key_id: 0, seq_nos: [] });
      u.count++;
      if (typeof e.hmacKeyId === 'string' && !auditKeys.keys.has(e.hmacKeyId)) u.unknown_key_id++;
      if (u.seq_nos.length < UNVERIFIED_LISTED) u.seq_nos.push(e.seqNo);
    }
  });
  return result;
}

/** Events the windows of these runs hold together, each counted once per window it is in. */
function windowCopies(windows: readonly RunWindow[]): number {
  return windows.reduce((n, w) => n + (w.range ? w.range.max - w.range.min + 1 : 0), 0);
}

/**
 * Loads the windows of the runs `ids` (locateWindows found them): every event inside one is
 * in the bundle (its links are checked offline), unverified ones marked, with their metadata
 * up to UNVERIFIED_META_BUDGET_BYTES per bundle.
 */
async function loadWindows(
  pool: Pool,
  result: ReadonlyMap<string, RunWindow>,
  ids: readonly string[],
  auditKeys: KeyRing<string>,
  alerts: UnverifiedAlerts,
): Promise<void> {
  const wanted = ids.map(id => result.get(id)!);

  // Step 1: overlapping windows merged.
  const ranges = wanted.flatMap(w => (w.range ? [w.range] : [])).sort((a, b) => a.min - b.min);
  const merged: Array<{ min: number; max: number }> = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r.min <= last.max + 1) last.max = Math.max(last.max, r.max);
    else merged.push({ ...r });
  }

  // Step 2: the window events, once each.
  let metaLeft = UNVERIFIED_META_BUDGET_BYTES;
  const events: BundleAuditEvent[] = [];
  for (const m of merged) {
    await forEachEvent<AuditEventDbRow>(pool, 'seq_no BETWEEN $1::bigint AND $2::bigint', [m.min, m.max], page => {
      for (const r of page) {
        const seq = Number(r.seq_no);
        const ev = bundleEventFromRow(r, auditKeys, size => {
          const cost = size * ranges.filter(x => seq >= x.min && seq <= x.max).length;
          if (cost > metaLeft) return false;
          metaLeft -= cost;
          return true;
        });
        const own = result.get(r.action_run_id);
        if (own?.range && seq >= own.range.min && seq <= own.range.max) own.ownSeqNos.push(seq);
        if (ev.unverified && !own) {
          const e = chainedEventFromRow(r);
          alerts.add(e, eventHashProblem(e, auditKeys) ?? 'unverified');
        }
        events.push(ev);
      }
    });
  }

  // Step 3: each run's slice.
  for (const w of wanted) {
    if (w.range) w.window = events.slice(firstAt(events, w.range.min), firstAt(events, w.range.max + 1));
  }
}

/**
 * The run's stored execution result, for the bundle: only if it still has the hash
 * recorded in the HMAC'd 'executed' event. One run's at a time, within the byte budget
 * (the database login can write one of the largest size on every row).
 */
async function executionResultFields(
  pool: Pool, run: ViewRow, executed: ChainedEvent,
): Promise<Pick<EvidenceRun, 'execution_result' | 'execution_result_unverified' | 'execution_result_omitted'>> {
  const { rows } = await pool.query<{ size: number | null }>(
    'SELECT octet_length(execution_result::text) AS size FROM action_runs WHERE id = $1', [run.id]);
  const size = rows[0]?.size ?? null;
  if (size === null) return { execution_result: null };
  const recorded = metaOf(executed)['result_hash'];
  const out = await withinBudget(pool, readCost(size),
    async c => (await c.query<{ execution_result: unknown }>(
      `SELECT ${boundedExecutionResult()} FROM action_runs WHERE id = $1`, [run.id])).rows,
    ([row]) => {
      const result = row?.execution_result ?? null;
      if (result === null) return { execution_result: null };
      if (typeof recorded !== 'string' || resultHash(result) !== recorded) return { execution_result: null, execution_result_unverified: true as const };
      return canonicalizable(result, BUNDLE_RUN_FIELD_DEPTH)
        ? { execution_result: result }
        : { execution_result: null, execution_result_omitted: true as const };
    });
  if (out.execution_result_unverified && typeof recorded === 'string') reportRowMismatch('evidence_export', run, ['execution_result']);
  return out;
}

/**
 * One run as its verified audit events describe it (src/audit/proof.ts). The
 * row is only the index: every field in the bundle comes from the chain, the
 * receipt only if its signature verifies, and the stored execution result only
 * if it still has the hash recorded in the HMAC'd 'executed' event. The bundle
 * is signed by the gateway, so nothing the database login can rewrite goes
 * into it unchecked.
 */
async function buildEvidenceRun(
  pool: Pool,
  config: GatewayConfig,
  run: ViewRow,
  view: RunView,
  w: RunWindow,
): Promise<EvidenceRun> {
  const prop = view.proposal;
  const base: EvidenceRun = {
    correlation_id: prop.correlationId,
    tool_name: prop.toolName,
    action_class: prop.actionClass,
    actor_id: prop.actorId,
    catalog_version: prop.catalogVersion,
    risk_tier: prop.riskTier,
    current_state: view.state,
    payload_hash: prop.payloadHash,
    ttl_expires_at: prop.ttlExpiresAt === null ? null : (isoOrNull(prop.ttlExpiresAt) ?? UNREADABLE_TIME),
    approved_by: view.approved?.actorId ?? null,
    execution_result: null,
    receipt: null,
    audit_events: w.window,
    run_seq_nos: w.ownSeqNos,
    ...(w.unverified ? { unverified_events: w.unverified } : {}),
  };

  if (view.state === 'executed') Object.assign(base, await executionResultFields(pool, run, view.last));

  const d = view.decision;
  if (d) {
    const found = await findReceipt(pool, receiptKeysOf(config), {
      correlationId: prop.correlationId, decision: d.eventType as 'approved' | 'rejected', seqNo: d.seqNo, eventHash: d.eventHash, hmacKeyId: d.hmacKeyId,
    }, 'evidence_export');
    if (found.kind === 'valid') {
      if (canonicalizable(found.stored, BUNDLE_RUN_FIELD_DEPTH)) base.receipt = found.stored;
      else base.receipt_omitted = true;
    } else if (found.kind === 'invalid') {
      base.receipt_invalid = true;
    }
  }

  if (prop.quorumThreshold > 1 && view.votes.length > 0) {
    base.quorum_votes = view.votes.map(v => {
      const via = metaOf(v)['via'];
      return {
        approver_id: v.actorId,
        voted_at: v.createdAt,
        via: via === 'ui' || via === 'slack' ? via : null,
        seq_no: v.seqNo,
      };
    });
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
  runs: RunView[],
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
          runs.map(({ proposal }) => ({
            actionRunId: proposal.runId,
            correlationId: proposal.correlationId,
            eventType: 'evidence_exported',
            actorId: exporterId,
            toolName: proposal.toolName,
            payloadHash: proposal.payloadHash,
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

  /** The run from events already verified (locateWindows). */
  function viewVerified(run: ViewRow, own: ChainedEvent[], cutoff: number): RunView {
    const chain = new ChainProof(pool, config.auditHmacKeys, { step: 'evidence_export', runId: run.id });
    chain.markVerified(own);
    return viewRun(chain, run, own, cutoff);
  }

  /** Those of these runs whose first 'proposed' event names a key id this gateway doesn't hold. */
  async function underUnknownKey(runIds: string[]): Promise<Set<string>> {
    if (runIds.length === 0) return new Set();
    const { rows } = await pool.query<{ id: string; kid: string }>(
      `SELECT r.id, left(e.kid, 64) AS kid FROM unnest($1::uuid[]) AS r(id)
         CROSS JOIN LATERAL (SELECT ${eventKeyIdColumn('', 'kid')} FROM audit_events
                              WHERE action_run_id = r.id AND event_type = 'proposed' ORDER BY seq_no LIMIT 1) e`, [runIds]);
    return new Set(rows.filter(r => !config.auditHmacKeys.keys.has(r.kid)).map(r => r.id));
  }

  type Proven = { run: ViewRow; view: RunView; w: RunWindow };

  /** Views each run from its own verified events; the runs that can't be proven are reported and returned apart. */
  async function views(rows: ViewRow[], windows: Map<string, RunWindow>): Promise<{ proven: Proven[]; unproven: ViewRow[] }> {
    const cutoff = await loadBindingCutoff(pool);
    const proven: Proven[] = [];
    const unproven: ViewRow[] = [];
    for (const run of rows) {
      const w = windows.get(run.id)!;
      const v = await attempt(async () => viewVerified(run, w.own, cutoff));
      if (!v.ok) { reportUnproven('evidence_export', run, v.check, v.detail); unproven.push(run); continue; }
      reportRowMismatch('evidence_export', run, v.value.mismatches);
      proven.push({ run, view: v.value, w });
    }
    return { proven, unproven };
  }

  function sign(bundle: EvidenceBundle): void {
    if (!config.receiptSigningKeys) return;
    bundle.key_id = config.receiptSigningKeys.activeKeyId;
    bundle.signature = signBundle(
      bundle,
      config.receiptSigningKeys,
    );
  }

  return {
    async getRunEvidence(correlationId, exporterId) {
      const { rows } = await pool.query<ViewRow>(
        `SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE correlation_id = $1`,
        [correlationId],
      );
      const run = rows[0];
      if (!run) return null;

      const alerts = new UnverifiedAlerts('evidence_export');
      const auditMap = await locateWindows(pool, [run.id], config.auditHmacKeys, alerts);
      await loadWindows(pool, auditMap, [run.id], config.auditHmacKeys, alerts); // one run: whatever its size
      alerts.finish();
      const { proven: [proven] } = await views([run], auditMap);
      if (!proven) return 'unverified';
      if (!(TERMINAL_STATES as ReadonlySet<string>).has(proven.view.state)) return 'not_terminal';

      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'single_run',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs: [await buildEvidenceRun(pool, config, run, proven.view, proven.w)],
        embedded_keys: embeddedKeys,
        signature: null,
      };
      sign(bundle);

      await appendEvidenceExportedEvents(pool, config, [proven.view], 'single_run', exporterId);

      return bundle;
    },

    async getAgentEvidence(actorId, from, to, exporterId) {
      // The runs recorded for the agent, oldest first, keeping those with a verified proposal
      // (src/audit/proposals.ts). Rows without one are counted, never against the limit: the
      // database login can insert any number of them.
      const excluded: ExcludedRuns = { count: 0, unverified_proposal: 0, unknown_key_id: 0, unproven: 0, unknown_key_correlation_ids: [] };
      const ids: string[] = [];
      let after: { at: string; id: string } | undefined;
      for (;;) {
        throwIfAbandoned();
        const { rows: page }: { rows: Array<{ id: string; correlation_id: string; at: string }> } = await pool.query(
          `SELECT id, correlation_id, created_at::text AS at FROM action_runs
            WHERE actor_id = $1 AND created_at >= $2 AND created_at < $3
              AND ($4::timestamptz IS NULL OR (created_at, id) > ($4::timestamptz, $5::uuid))
            ORDER BY created_at ASC, id ASC LIMIT ${AGENT_WALK_PAGE}`,
          [actorId, from, to, after?.at ?? null, after?.id ?? null]);
        const { verdict } = await checkProposals(pool, config.auditHmacKeys, page, { site: 'evidence_export' });
        const without = page.filter(r => verdict.get(r.id) !== true);
        for (const r of page) if (verdict.get(r.id) === true) ids.push(r.id);
        excluded.count += without.length;
        excluded.unverified_proposal += without.length;
        const unknown = await underUnknownKey(without.map(r => r.id));
        excluded.unknown_key_id += unknown.size;
        for (const r of without) {
          if (unknown.has(r.id) && excluded.unknown_key_correlation_ids.length < UNVERIFIED_LISTED) excluded.unknown_key_correlation_ids.push(r.correlation_id);
        }
        if (ids.length > MAX_AGENT_RUNS) return 'too_many_runs';
        if (page.length < AGENT_WALK_PAGE) break;
        after = page[page.length - 1]!;
      }

      const { rows } = ids.length === 0 ? { rows: [] as ViewRow[] } : await pool.query<ViewRow>(
        `SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = ANY($1::uuid[]) ORDER BY created_at ASC, id ASC`, [ids]);
      const alerts = new UnverifiedAlerts('evidence_export');
      const windows = await locateWindows(pool, rows.map(r => r.id), config.auditHmacKeys, alerts);
      const viewed = await views(rows, windows);
      // Runs the audit log doesn't prove (or proves to be another agent's) are left out,
      // reported (run_unproven) and counted in the bundle: they would otherwise block the export for good.
      const proven = viewed.proven.filter(p => p.view.proposal.actorId === actorId);
      excluded.unproven = rows.length - proven.length;
      excluded.count += excluded.unproven;
      if (proven.length > 1 && windowCopies(proven.map(p => p.w)) > MAX_AGENT_WINDOW_COPIES) {
        alerts.finish();
        return 'too_large'; // before any window event is loaded; nothing was exported, so nothing is recorded
      }
      await loadWindows(pool, windows, proven.map(p => p.run.id), config.auditHmacKeys, alerts);
      alerts.finish();
      if (proven.length === 0) return excluded.count > 0 ? { excluded_runs: excluded } : 'no_runs';

      const runs: EvidenceRun[] = [];
      for (const p of proven) {
        throwIfAbandoned();
        runs.push(await buildEvidenceRun(pool, config, p.run, p.view, p.w));
      }
      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'agent_range',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs,
        embedded_keys: embeddedKeys,
        ...(excluded.count > 0 ? { excluded_runs: excluded } : {}),
        signature: null,
      };
      sign(bundle);

      await appendEvidenceExportedEvents(pool, config, proven.map(p => p.view), 'agent_range', exporterId);

      return bundle;
    },
  };
}
