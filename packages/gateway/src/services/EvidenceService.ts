import type { Pool, PoolClient } from 'pg';
import { createPublicKey, createPrivateKey, sign } from 'node:crypto';
import { logger } from '../logger';
import type { GatewayConfig, KeyRing } from '../config';
import type { StoredReceipt, ApprovalReceipt } from '../receipt/types';
import type { ReceiptKeyPair } from '../receipt/signer';
import { batchFlush } from '../audit/writer';
import { TERMINAL_STATES } from '../state-machine/machine';
import { canonicalize } from '../audit/canonical';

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
  receipt: StoredReceipt | null;
  audit_events: BundleAuditEvent[];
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
  if (!pair) throw new Error(`bundle signer: key '${keyId}' not in key ring`);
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
}

interface AuditEventDbRow {
  action_run_id: string;
  seq_no: string;
  event_type: string;
  actor_id: string | null;
  tool_name: string;
  payload_hash: string;
  metadata: unknown | null;
  prev_event_hash: string;
  event_hash: string;
  created_at: Date;
  hash_version: number;
}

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

async function fetchAuditEvents(
  pool: Pool,
  runIds: string[],
): Promise<Map<string, BundleAuditEvent[]>> {
  if (runIds.length === 0) return new Map();
  const placeholders = runIds.map((_, i) => `$${i + 1}`).join(',');
  const { rows } = await pool.query<AuditEventDbRow>(
    `SELECT action_run_id, seq_no, event_type, actor_id, tool_name, payload_hash,
            metadata, prev_event_hash, event_hash, created_at, hash_version
     FROM audit_events
     WHERE action_run_id = ANY(ARRAY[${placeholders}]::uuid[])
     ORDER BY seq_no ASC`,
    runIds,
  );
  const result = new Map<string, BundleAuditEvent[]>();
  for (const r of rows) {
    const list = result.get(r.action_run_id) ?? [];
    list.push({
      seq_no: Number(r.seq_no),
      event_type: r.event_type,
      actor_id: r.actor_id,
      tool_name: r.tool_name,
      payload_hash: r.payload_hash,
      meta: r.metadata ?? null,
      prev_event_hash: r.prev_event_hash,
      event_hash: r.event_hash,
      created_at: new Date(r.created_at).toISOString(),
      hash_version: r.hash_version,
    });
    result.set(r.action_run_id, list);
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
  auditEvents: BundleAuditEvent[],
  receipt: StoredReceipt | null,
): EvidenceRun {
  return {
    correlation_id: run.correlation_id,
    tool_name: run.tool_name,
    action_class: run.action_class,
    actor_id: run.actor_id,
    catalog_version: run.catalog_version,
    risk_tier: run.risk_tier,
    current_state: run.current_state,
    payload_hash: run.payload_hash,
    ttl_expires_at: run.ttl_expires_at ? run.ttl_expires_at.toISOString() : null,
    approved_by: run.approved_by,
    execution_result: run.execution_result ?? null,
    receipt,
    audit_events: auditEvents,
  };
}

async function appendEvidenceExportedEvents(
  pool: Pool,
  config: GatewayConfig,
  runs: RunDbRow[],
  bundleKind: 'single_run' | 'agent_range',
  exporterId: string,
): Promise<void> {
  if (runs.length === 0) return;
  const client: PoolClient = await pool.connect();
  try {
    await client.query('BEGIN');
    await batchFlush(
      client,
      runs.map(run => ({
        actionRunId: run.id,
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
    logger.error({ err: (err as Error).message }, 'appendEvidenceExportedEvents: failed');
  } finally {
    client.release();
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
                execution_result
         FROM action_runs
         WHERE correlation_id = $1`,
        [correlationId],
      );
      const run = rows[0];
      if (!run) return null;
      if (!(TERMINAL_STATES as ReadonlySet<string>).has(run.current_state)) return 'not_terminal';

      const [auditMap, receiptMap] = await Promise.all([
        fetchAuditEvents(pool, [run.id]),
        fetchReceipts(pool, [run.correlation_id]),
      ]);

      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'single_run',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs: [buildEvidenceRun(run, auditMap.get(run.id) ?? [], receiptMap.get(run.correlation_id) ?? null)],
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

      appendEvidenceExportedEvents(pool, config, [run], 'single_run', exporterId).catch((err: unknown) => {
        logger.error({ correlationId, err: (err as Error).message }, 'evidence export audit: unexpected error');
      });

      return bundle;
    },

    async getAgentEvidence(actorId, from, to, exporterId) {
      const MAX_RUNS = 500;
      const { rows } = await pool.query<RunDbRow>(
        `SELECT id, correlation_id, tool_name, action_class, actor_id, catalog_version,
                risk_tier, current_state, payload_hash, ttl_expires_at, approved_by,
                execution_result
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

      const [auditMap, receiptMap] = await Promise.all([
        fetchAuditEvents(pool, rows.map(r => r.id)),
        fetchReceipts(pool, rows.map(r => r.correlation_id)),
      ]);

      const bundle: EvidenceBundle = {
        v: 1,
        bundle_kind: 'agent_range',
        exported_at: new Date().toISOString(),
        key_id: null,
        runs: rows.map(run => buildEvidenceRun(
          run,
          auditMap.get(run.id) ?? [],
          receiptMap.get(run.correlation_id) ?? null,
        )),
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

      appendEvidenceExportedEvents(pool, config, rows, 'agent_range', exporterId).catch((err: unknown) => {
        logger.error({ actorId, err: (err as Error).message }, 'evidence export audit: unexpected error');
      });

      return bundle;
    },
  };
}
