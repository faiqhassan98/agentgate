/**
 * Unit tests for the executor worker. Uses real in-memory data structures but
 * mocks the DB pool client and GitHubConnector so no DB or network is needed.
 */
import { claimAndRun } from '../src/executor/worker';
import type { GitHubConnector, ConnectorResult } from '../src/connectors/types';
import { makeKeyRing } from '../src/config';
import { ToolCatalog } from '../src/tools/registry';
import { encryptPayload, makeAad } from '../src/crypto/payload';
import { bindingHash } from '../src/audit/canonical';
import { randomUUID } from 'node:crypto';
import { chainEvent, GENESIS_HASH, type ChainedEvent } from '../src/audit/chain';

// ---- Minimal config --------------------------------------------------------

const ENC_KEY_HEX = 'a'.repeat(64);
const AUDIT_KEY   = 'unit-test-audit-key-32-chars-min';
const REDACT_KEY  = 'unit-test-redact-key-32-chars-min';

const payloadKeys = makeKeyRing(Buffer.from(ENC_KEY_HEX, 'hex'));
const auditHmacKeys = makeKeyRing(AUDIT_KEY);

const baseConfig = {
  payloadKeys,
  auditHmacKeys,
  redactionHmacKey: REDACT_KEY,
  retentionDays: 30,
  circuitBreakerResetSecs: 300,
  resultRetentionHours: 24,
  identityMode: 'env' as const,
  approverId: 'approver-001',
  executionWindowSecs: 900,
};

// ---- The run's audit chain (the executor proves every run from it) ---------

/** Genuine events per run id, HMAC'd with the audit key: proposed, escalated, approved. */
const chains = new Map<string, ChainedEvent[]>();

function eventRow(e: ChainedEvent): Record<string, unknown> {
  return {
    seq_no: String(e.seqNo), action_run_id: e.actionRunId, event_type: e.eventType, actor_id: e.actorId,
    tool_name: e.toolName, payload_hash: e.payloadHash, payload_redacted: e.payloadRedacted ?? null,
    metadata: e.metadata ?? null, prev_event_hash: e.prevEventHash, event_hash: e.eventHash,
    hmac_key_id: e.hmacKeyId, created_at: new Date(e.createdAt), hash_version: e.hashVersion,
  };
}

function genuineChain(run: { id: string; correlation_id: string; actor_id: string; tool_name: string; payload_hash: string;
  idempotency_key: string; catalog_version: string | null; ttl_expires_at: Date }): ChainedEvent[] {
  const now = Date.now();
  let head = { seqNo: 0, eventHash: GENESIS_HASH };
  const out: ChainedEvent[] = [];
  const add = (eventType: string, actorId: string, metadata: Record<string, unknown>, at: number) => {
    const e = chainEvent({ actionRunId: run.id, correlationId: run.correlation_id, eventType, actorId,
      toolName: run.tool_name, payloadHash: run.payload_hash, metadata }, head, auditHmacKeys, new Date(at));
    out.push(e);
    head = { seqNo: e.seqNo, eventHash: e.eventHash };
  };
  add('proposed', run.actor_id, { idempotency_key: run.idempotency_key, action_class: 'read', risk_tier: 1,
    ...(run.catalog_version !== null ? { catalog_version: run.catalog_version } : {}),
    ttl_expires_at: run.ttl_expires_at.toISOString(), quorum_threshold: 1 }, now - 3000);
  add('escalated', run.actor_id, { from: 'proposed', to: 'pending_approval', reason: null }, now - 2000);
  add('approved', baseConfig.approverId, { from: 'pending_approval', to: 'approved', reason: null }, now - 1000);
  return out;
}

// ---- Catalog ---------------------------------------------------------------

function makeCatalog(): ToolCatalog {
  const c = new ToolCatalog();
  c.register('get_issue', {
    actionClass: 'read',
    riskTier: 1,
    resourceKey: '{owner}/{repo}',
    resourceAllowlist: ['test-org/test-repo'],
    auditPlainFields: ['owner', 'repo'],
    schema: {
      type: 'object',
      additionalProperties: false,
      maxProperties: 3,
      properties: {
        owner:  { type: 'string', maxLength: 100 },
        repo:   { type: 'string', maxLength: 100 },
        number: { type: 'number' },
      },
    },
  });
  return c;
}

// ---- Mock pool factory -----------------------------------------------------

interface MockQueryCall {
  text: string;
  values?: unknown[];
}

function makeMockClient(runRow: Record<string, unknown> | null, queryLog: MockQueryCall[]) {
  const applyResult = { rows: [{ id: runRow?.id, current_state: 'executed', approved_by: null }], rowCount: 1 };
  const updateResult = { rows: [], rowCount: 1 };
  const auditRows = { rows: [{ id: randomUUID(), seq_no: 1, payload_hash: 'a'.repeat(64), hmac: 'x'.repeat(64) }], rowCount: 1 };
  const chainHeadLock = { rows: [{ seq_no: 0, event_hash: '0'.repeat(64), db_now: new Date(), prev_created_at: null }], rowCount: 1 };

  // applyEventTx does SELECT ... FROM action_runs WHERE id = $1 and needs these fields.
  const applySelectRow = runRow ? {
    id: runRow.id,
    tool_name: runRow.tool_name,
    actor_id: runRow.actor_id,
    payload_hash: runRow.payload_hash,
    current_state: runRow.current_state,
    ttl_expires_at: null,
    approved_by: null,
    correlation_id: runRow.correlation_id,
    db_now: new Date(),
  } : null;

  return {
    query: jest.fn(async (text: string, values?: unknown[]) => {
      queryLog.push({ text, values });
      const t = typeof text === 'string' ? text : (text as { text: string }).text;
      if (/BEGIN/.test(t)) return { rows: [], rowCount: 0 };
      if (/COMMIT/.test(t)) return { rows: [], rowCount: 0 };
      if (/ROLLBACK/.test(t)) return { rows: [], rowCount: 0 };
      if (/FROM action_runs ar/.test(t)) return { rows: runRow ? [runRow] : [], rowCount: runRow ? 1 : 0 };
      // The executor's proof (src/audit/proof.ts) reads the run's chain.
      if (/FROM public\.audit_binding_cutoff/.test(t)) return { rows: [{ seq_no: '0' }], rowCount: 1 };
      if (/SELECT clock_timestamp\(\) AS now/.test(t)) return { rows: [{ now: new Date() }], rowCount: 1 };
      const chain = runRow ? chains.get(String(runRow.id)) ?? [] : [];
      if (/FROM public\.audit_events WHERE action_run_id/.test(t)) return { rows: chain.map(eventRow), rowCount: chain.length };
      // Bounded reads (src/audit/eventReads.ts) locate first, then load the located events by seq_no.
      if (/FROM public\.audit_events WHERE seq_no = ANY\(\$1::bigint\[\]\)/.test(t)) {
        const want = new Set(((values?.[0] ?? []) as Array<string | number>).map(Number));
        const got = chain.filter(e => want.has(e.seqNo)).map(eventRow);
        return { rows: got, rowCount: got.length };
      }
      if (/FROM public\.audit_chain_head h/.test(t)) {
        const seqs = ((values?.[0] ?? []) as number[]).map(Number);
        const last = chain[chain.length - 1]!;
        const head = { head_seq: String(last.seqNo), head_hash: last.eventHash };
        const near = chain.filter(e => seqs.includes(e.seqNo)).map(e => ({ ...eventRow(e), ...head }));
        return { rows: near.length > 0 ? near : [{ seq_no: null, ...head }], rowCount: Math.max(near.length, 1) };
      }
      // The audit writer's head lock (migration 026: a SECURITY DEFINER function).
      if (/FROM public\.audit_lock_head\(\)/.test(t)) return chainHeadLock;
      // The audit writer: DB time and the head event (none here).
      // (Explicit, size-bounded columns since migration 032: src/db/sizeLimits.ts eventColumns('e').)
      if (/clock_timestamp\(\) AS db_now, e\.seq_no/.test(t)) return { rows: [{ db_now: new Date(), seq_no: null }], rowCount: 1 };
      if (/INSERT INTO audit_events/.test(t)) return auditRows;
      // recordOutcome: lock the run under this claim.
      if (/execution_claimed_at = \$2::timestamptz/.test(t)) return { rows: [{ current_state: 'executing' }], rowCount: 1 };
      if (/FROM action_runs WHERE id/.test(t)) return { rows: applySelectRow ? [applySelectRow] : [], rowCount: applySelectRow ? 1 : 0 };
      if (/INSERT INTO circuit_breaker/.test(t)) return { rows: [{ error_count: 1, tripped: false }], rowCount: 1 };
      if (/UPDATE circuit_breaker/.test(t)) return { rows: [{ tripped: false, error_count: 1 }], rowCount: 1 };
      // The claim reads back its execution_claimed_at.
      if (/RETURNING to_char\(execution_claimed_at/.test(t)) return { rows: [{ claimed_at: '2026-01-01T00:00:00.000001Z' }], rowCount: 1 };
      if (/UPDATE action_runs/.test(t)) return applyResult;
      return updateResult;
    }),
    release: jest.fn(),
    // withClient listens for connection errors during the checkout.
    on: jest.fn(),
    removeListener: jest.fn(),
  };
}

function makeMockPool(runRow: Record<string, unknown> | null, queryLog: MockQueryCall[]) {
  const client = makeMockClient(runRow, queryLog);
  return {
    connect: jest.fn(async () => client),
    query: jest.fn(async (text: string) => {
      // isBreakerTripped check
      if (/circuit_breaker/.test(text)) return { rows: [], rowCount: 0 };
      return { rows: [], rowCount: 0 };
    }),
    _client: client,
  };
}

// ---- Helpers ----------------------------------------------------------------

function makeEncryptedRun(
  toolName: string,
  payload: unknown,
  catalogVersion: string | null = null,
): {
  id: string; correlation_id: string; tool_name: string; action_class: string; risk_tier: number; current_state: string;
  payload_encrypted: Buffer; payload_key_id: string;
  payload_hash: string; actor_id: string;
  idempotency_key: string; catalog_version: string | null;
  ttl_expires_at: Date; quorum_threshold: number; approved_by: string;
} {
  const id = randomUUID();
  const actorId = 'actor-001';
  const idemKey = `key-${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const aad = makeAad(actorId, idemKey, toolName, catalogVersion);
  const plaintext = JSON.stringify(payload);
  const { ciphertext, keyId } = encryptPayload(payloadKeys, plaintext, aad);
  const hash = bindingHash(toolName, catalogVersion, payload as Record<string, unknown>);
  const run = {
    id,
    correlation_id: randomUUID(),
    tool_name: toolName,
    action_class: 'read',
    risk_tier: 1,
    current_state: 'approved',
    payload_encrypted: ciphertext,
    payload_key_id: keyId,
    payload_hash: hash,
    actor_id: actorId,
    idempotency_key: idemKey,
    catalog_version: catalogVersion,
    ttl_expires_at: new Date(Math.floor(Date.now() / 1000) * 1000 + 3600_000),
    quorum_threshold: 1,
    approved_by: baseConfig.approverId,
  };
  chains.set(id, genuineChain(run));
  return run;
}

// ---- Tests ------------------------------------------------------------------

describe('executor worker — unit', () => {
  it('calls connector and transitions to executed on success', async () => {
    const catalog = makeCatalog();
    const payload = { owner: 'test-org', repo: 'test-repo', number: 1 };
    const runRow = makeEncryptedRun('get_issue', payload);

    const queryLog: MockQueryCall[] = [];
    const pool = makeMockPool(runRow, queryLog) as unknown as Parameters<typeof claimAndRun>[0];

    const mockConnector: GitHubConnector = {
      call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: { number: 1, title: 'Issue title' } })),
    };

    // The run is one the executor may pick up (verified proposal: src/audit/proposals.ts, tested against a real database).
    const result = await claimAndRun(pool, baseConfig, catalog, mockConnector, [], undefined, undefined, { approved: [runRow.id], executing: [] });

    expect(result).toBe(true);
    expect(mockConnector.call).toHaveBeenCalledTimes(1);
    expect(mockConnector.call).toHaveBeenCalledWith('get_issue', payload);
  });

  it('transitions to failed on connector error without calling recordConnectorFailure twice', async () => {
    const catalog = makeCatalog();
    const payload = { owner: 'test-org', repo: 'test-repo', number: 2 };
    const runRow = makeEncryptedRun('get_issue', payload);

    const queryLog: MockQueryCall[] = [];
    const pool = makeMockPool(runRow, queryLog) as unknown as Parameters<typeof claimAndRun>[0];

    const mockConnector: GitHubConnector = {
      call: jest.fn(async (): Promise<ConnectorResult> => ({
        ok: false,
        transient: true,
        message: 'simulated timeout',
      })),
    };

    // The run is one the executor may pick up (verified proposal: src/audit/proposals.ts, tested against a real database).
    const result = await claimAndRun(pool, baseConfig, catalog, mockConnector, [], undefined, undefined, { approved: [runRow.id], executing: [] });

    expect(result).toBe(true);
    expect(mockConnector.call).toHaveBeenCalledTimes(1);
    // Verify a circuit_breaker INSERT/UPDATE was attempted.
    const cbQuery = queryLog.find(q => q.text.includes('circuit_breaker'));
    expect(cbQuery).toBeDefined();
  });

  it('returns false when queue is empty', async () => {
    const catalog = makeCatalog();
    const queryLog: MockQueryCall[] = [];
    const pool = makeMockPool(null, queryLog) as unknown as Parameters<typeof claimAndRun>[0];

    const mockConnector: GitHubConnector = {
      call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: {} })),
    };

    const result = await claimAndRun(pool, baseConfig, catalog, mockConnector);

    expect(result).toBe(false);
    expect(mockConnector.call).not.toHaveBeenCalled();
  });

  it('transitions to failed with PAYLOAD_HASH_MISMATCH when ciphertext is tampered', async () => {
    const catalog = makeCatalog();
    const payload = { owner: 'test-org', repo: 'test-repo', number: 3 };
    const runRow = makeEncryptedRun('get_issue', payload);

    // Tamper the ciphertext: flip a byte in the body portion.
    const tampered = Buffer.from(runRow.payload_encrypted);
    const byte12 = tampered[12] ?? 0;
    tampered[12] = byte12 ^ 0xff;
    const tamperedRun = { ...runRow, payload_encrypted: tampered };

    const queryLog: MockQueryCall[] = [];
    const pool = makeMockPool(tamperedRun, queryLog) as unknown as Parameters<typeof claimAndRun>[0];

    const mockConnector: GitHubConnector = {
      call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: {} })),
    };

    // The run is one the executor may pick up (verified proposal: src/audit/proposals.ts, tested against a real database).
    const result = await claimAndRun(pool, baseConfig, catalog, mockConnector, [], undefined, undefined, { approved: [runRow.id], executing: [] });

    expect(result).toBe(true);
    // Connector must NOT have been called.
    expect(mockConnector.call).not.toHaveBeenCalled();
    // execution_failed event should have been issued — verify via UPDATE action_runs to 'failed' state.
    const failedUpdate = queryLog.filter(q => /UPDATE action_runs/.test(q.text) && Array.isArray(q.values) && q.values.includes('failed'));
    expect(failedUpdate.length).toBeGreaterThan(0);
  });

  // Regression: every early-return path in the claim phase must release the client exactly once.
  // A leaky claim (no try/finally) exhausts the pool on an idle queue.
  describe('client.release() called exactly once on all early-return paths', () => {
    function countReleases(pool: ReturnType<typeof makeMockPool>): number {
      return (pool._client.release as jest.Mock).mock.calls.length;
    }

    it('releases exactly once when queue is empty', async () => {
      const catalog = makeCatalog();
      const queryLog: MockQueryCall[] = [];
      const pool = makeMockPool(null, queryLog);
      await claimAndRun(pool as unknown as Parameters<typeof claimAndRun>[0], baseConfig, catalog, {
        call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: {} })),
      });
      expect(countReleases(pool)).toBe(1);
    });

    it('releases exactly once when ciphertext is tampered (early return after fail-event)', async () => {
      const catalog = makeCatalog();
      const payload = { owner: 'test-org', repo: 'test-repo', number: 99 };
      const runRow = makeEncryptedRun('get_issue', payload);
      const tampered = Buffer.from(runRow.payload_encrypted);
      tampered[12] = (tampered[12] ?? 0) ^ 0xff;
      const queryLog: MockQueryCall[] = [];
      const pool = makeMockPool({ ...runRow, payload_encrypted: tampered }, queryLog);
      await claimAndRun(pool as unknown as Parameters<typeof claimAndRun>[0], baseConfig, catalog, {
        call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: {} })),
      });
      expect(countReleases(pool)).toBe(1);
    });

    it('releases exactly once when resourceAllowlist blocks', async () => {
      const blockCatalog = new ToolCatalog();
      blockCatalog.register('get_issue', {
        actionClass: 'read', riskTier: 1,
        resourceKey: '{owner}/{repo}',
        resourceAllowlist: ['only-allowed/repo'],
        schema: { type: 'object', additionalProperties: false, maxProperties: 3,
          properties: { owner: { type: 'string', maxLength: 100 }, repo: { type: 'string', maxLength: 100 }, number: { type: 'number' } } },
      });
      const payload = { owner: 'test-org', repo: 'test-repo', number: 98 };
      const runRow = makeEncryptedRun('get_issue', payload);
      const queryLog: MockQueryCall[] = [];
      const pool = makeMockPool(runRow, queryLog);
      await claimAndRun(pool as unknown as Parameters<typeof claimAndRun>[0], baseConfig, blockCatalog, {
        call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: {} })),
      });
      expect(countReleases(pool)).toBe(1);
    });
  });

  it('transitions to failed without calling connector when resourceAllowlist blocks', async () => {
    // Catalog with an empty allowlist (blocks everything).
    const catalog = new ToolCatalog();
    catalog.register('get_issue', {
      actionClass: 'read',
      riskTier: 1,
      resourceKey: '{owner}/{repo}',
      resourceAllowlist: ['only-allowed/repo'],
      schema: {
        type: 'object',
        additionalProperties: false,
        maxProperties: 3,
        properties: {
          owner:  { type: 'string', maxLength: 100 },
          repo:   { type: 'string', maxLength: 100 },
          number: { type: 'number' },
        },
      },
    });

    const payload = { owner: 'test-org', repo: 'test-repo', number: 4 };
    const runRow = makeEncryptedRun('get_issue', payload);

    const queryLog: MockQueryCall[] = [];
    const pool = makeMockPool(runRow, queryLog) as unknown as Parameters<typeof claimAndRun>[0];

    const mockConnector: GitHubConnector = {
      call: jest.fn(async (): Promise<ConnectorResult> => ({ ok: true, data: {} })),
    };

    // The run is one the executor may pick up (verified proposal: src/audit/proposals.ts, tested against a real database).
    const result = await claimAndRun(pool, baseConfig, catalog, mockConnector, [], undefined, undefined, { approved: [runRow.id], executing: [] });

    expect(result).toBe(true);
    expect(mockConnector.call).not.toHaveBeenCalled();
  });
});
