import type { Pool, PoolClient } from 'pg';
import { createPublicKey, createPrivateKey, sign } from 'node:crypto';
import type { GatewayConfig, KeyRing } from '../config';
import type { StoredReceipt } from '../receipt/types';
import { findReceipt, receiptKeysOf } from '../receipt/repair';
import {
  attempt, ChainProof, loadBindingCutoff, metaOf, reportRowMismatch, reportUnproven, viewRun, VIEW_ROW_COLUMNS,
  type RunView, type ViewRow,
} from '../audit/proof';
import type { ChainedEvent } from '../audit/chain';
import type { ReceiptKeyPair } from '../receipt/signer';
import { batchFlush } from '../audit/writer';
import { TERMINAL_STATES } from '../state-machine/machine';
import { canonicalize, resultHash } from '../audit/canonical';
import { chainedEventFromRow, eventHashProblem, isoOrNull, UNREADABLE_TIME } from '../audit/chain';
import { UnverifiedAlerts } from '../audit/alerts';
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
  /** Stored receipts name the decision, but none verifies with the gateway's keys (receipt is null). */
  receipt_invalid?: true;
  /**
   * The row's execution_result doesn't match the hash in the run's HMAC'd 'executed'
   * event (or the event predates result hashes): it is left out (execution_result is null).
   */
  execution_result_unverified?: true;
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

interface RunDbRow extends ViewRow {
  execution_result: unknown | null;
}

const RUN_COLUMNS = `${VIEW_ROW_COLUMNS}, execution_result`;

/** SELECT * from audit_events, as node-postgres returns it. */
type AuditEventDbRow = Parameters<typeof chainedEventFromRow>[0] & { action_run_id: string };


// ---------------------------------------------------------------------------
// Service interface
// ---------------------------------------------------------------------------

export interface EvidenceService {
  /** 'unverified': the run can't be proven from its HMAC-verified audit events (AUDIT_PROOF_FAILED). */
  getRunEvidence(correlationId: string, exporterId: string): Promise<EvidenceBundle | null | 'not_terminal' | 'unverified'>;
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
  /** The run's own events, for viewRun (nothing trusted yet). */
  own: ChainedEvent[];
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
    `SELECT *
     FROM audit_events
     WHERE action_run_id = ANY(ARRAY[${ph}]::uuid[])
     ORDER BY seq_no ASC`,
    runIds,
  );

  const rangeByRun = new Map<string, { min: number; max: number; ownSeqNos: number[]; own: ChainedEvent[] }>();
  for (const r of ownRows) {
    const seqNo = Number(r.seq_no);
    const ex = rangeByRun.get(r.action_run_id);
    if (ex) {
      ex.min = Math.min(ex.min, seqNo);
      ex.max = Math.max(ex.max, seqNo);
      ex.ownSeqNos.push(seqNo);
      ex.own.push(chainedEventFromRow(r));
    } else {
      rangeByRun.set(r.action_run_id, { min: seqNo, max: seqNo, ownSeqNos: [seqNo], own: [chainedEventFromRow(r)] });
    }
  }

  if (rangeByRun.size === 0) {
    return new Map(runIds.map(id => [id, { window: [], ownSeqNos: [], own: [] }]));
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

  // Reported per export: the first few one by one, the rest as one count.
  const alerts = new UnverifiedAlerts('evidence_export');
  const toEvent = (r: AuditEventDbRow): BundleAuditEvent => {
    const ev = bundleEventFromRow(r, auditKeys);
    if (ev.unverified) {
      const e = chainedEventFromRow(r);
      alerts.add(e, eventHashProblem(e, auditKeys) ?? 'unverified');
    }
    return ev;
  };

  const allWindowEvents = windowRows.map(toEvent);
  alerts.finish();

  // Step 4: slice the global window rows into per-run windows
  const result = new Map<string, RunWindow>();
  for (const runId of runIds) {
    const rangeInfo = rangeByRun.get(runId);
    if (!rangeInfo) {
      result.set(runId, { window: [], ownSeqNos: [], own: [] });
      continue;
    }
    const windowMin = Math.max(1, rangeInfo.min - 1);
    const windowMax = rangeInfo.max;
    result.set(runId, {
      window: allWindowEvents.filter(e => e.seq_no >= windowMin && e.seq_no <= windowMax),
      ownSeqNos: rangeInfo.ownSeqNos,
      own: rangeInfo.own,
    });
  }
  return result;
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
  run: RunDbRow,
  view: RunView,
  auditWindow: BundleAuditEvent[],
  ownSeqNos: number[],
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
    audit_events: auditWindow,
    run_seq_nos: ownSeqNos,
  };

  const executed = view.state === 'executed' ? view.last : null;
  const result = run.execution_result ?? null;
  if (executed && result !== null) {
    const recorded = metaOf(executed)['result_hash'];
    if (typeof recorded !== 'string' || resultHash(result) !== recorded) {
      base.execution_result_unverified = true;
      if (typeof recorded === 'string') reportRowMismatch('evidence_export', run, ['execution_result']);
    } else if (representable(result, BUNDLE_RUN_FIELD_DEPTH)) {
      base.execution_result = result;
    } else {
      base.execution_result_omitted = true;
    }
  }

  const d = view.decision;
  if (d) {
    const found = await findReceipt(pool, receiptKeysOf(config), {
      correlationId: prop.correlationId, decision: d.eventType as 'approved' | 'rejected', seqNo: d.seqNo, eventHash: d.eventHash, hmacKeyId: d.hmacKeyId,
    }, 'evidence_export');
    if (found.kind === 'valid') {
      if (representable(found.stored, BUNDLE_RUN_FIELD_DEPTH)) base.receipt = found.stored;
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

  /** Views each run from its own events; a run that can't be proven is reported and left out. */
  async function views(rows: RunDbRow[], windows: Map<string, RunWindow>): Promise<Array<{ run: RunDbRow; view: RunView; w: RunWindow }>> {
    const cutoff = await loadBindingCutoff(pool);
    const out: Array<{ run: RunDbRow; view: RunView; w: RunWindow }> = [];
    for (const run of rows) {
      const w = windows.get(run.id) ?? { window: [], ownSeqNos: [], own: [] };
      const chain = new ChainProof(pool, config.auditHmacKeys, { step: 'evidence_export', runId: run.id });
      const v = await attempt(async () => viewRun(chain, run, w.own, cutoff));
      if (!v.ok) { reportUnproven('evidence_export', run, v.check, v.detail); continue; }
      reportRowMismatch('evidence_export', run, v.value.mismatches);
      out.push({ run, view: v.value, w });
    }
    return out;
  }

  function sign(bundle: EvidenceBundle): void {
    if (!config.receiptSigningKeys) return;
    bundle.key_id = config.receiptSigningKeys.activeKeyId;
    bundle.signature = signBundle(
      { v: bundle.v, bundle_kind: bundle.bundle_kind, exported_at: bundle.exported_at,
        key_id: bundle.key_id, runs: bundle.runs, embedded_keys: bundle.embedded_keys },
      config.receiptSigningKeys,
    );
  }

  return {
    async getRunEvidence(correlationId, exporterId) {
      const { rows } = await pool.query<RunDbRow>(
        `SELECT ${RUN_COLUMNS} FROM action_runs WHERE correlation_id = $1`,
        [correlationId],
      );
      const run = rows[0];
      if (!run) return null;

      const auditMap = await fetchAuditEvents(pool, [run.id], config.auditHmacKeys);
      const [proven] = await views([run], auditMap);
      if (!proven) return 'unverified';
      if (!(TERMINAL_STATES as ReadonlySet<string>).has(proven.view.state)) return 'not_terminal';

      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'single_run',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs: [await buildEvidenceRun(pool, config, run, proven.view, proven.w.window, proven.w.ownSeqNos)],
        embedded_keys: embeddedKeys,
        signature: null,
      };
      sign(bundle);

      await appendEvidenceExportedEvents(pool, config, [proven.view], 'single_run', exporterId);

      return bundle;
    },

    async getAgentEvidence(actorId, from, to, exporterId) {
      const MAX_RUNS = 500;
      const { rows } = await pool.query<RunDbRow>(
        `SELECT ${RUN_COLUMNS}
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

      const auditMap = await fetchAuditEvents(pool, rows.map(r => r.id), config.auditHmacKeys);
      // Runs the audit log doesn't prove (rows the database login inserted) are left out and
      // reported (run_unproven): they would otherwise block the export for good.
      const proven = (await views(rows, auditMap)).filter(p => p.view.proposal.actorId === actorId);
      if (proven.length === 0) return 'no_runs';

      const runs: EvidenceRun[] = [];
      for (const p of proven) runs.push(await buildEvidenceRun(pool, config, p.run, p.view, p.w.window, p.w.ownSeqNos));
      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'agent_range',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs,
        embedded_keys: embeddedKeys,
        signature: null,
      };
      sign(bundle);

      await appendEvidenceExportedEvents(pool, config, proven.map(p => p.view), 'agent_range', exporterId);

      return bundle;
    },
  };
}
