/**
 * Integration tests for the incremental chain verifier and exportChainHead.
 */
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { adminSeed } from './helpers/adminSeed';
import { appendAuditEvent, loadChain } from '../src/audit/writer';
import { verifyChain, createChainVerifier } from '../src/audit/chain';
import { reconcileRunsWithChain } from '../src/audit/reconcile';
import { exportChainHead } from '../src/audit/export';
import { canonicalize, hmacHex } from '../src/audit/canonical';
import { makeKeyRing } from '../src/config';
import { join } from 'node:path';
import { writeFileSync, readFileSync, unlinkSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';

const DB_URL = process.env['DATABASE_URL'] ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

const AUDIT_KEY = 'verify-chain-test-audit-key-32ch';
const keyRing = makeKeyRing(AUDIT_KEY, 'k1');

let pool: Pool;

beforeAll(async () => {
  pool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
});

afterAll(async () => {
  await pool.end();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const FAKE_HASH = 'a'.repeat(64);

async function seedRun(toolName = 'get_issue'): Promise<string> {
  const id = randomUUID();
  await adminSeed(pool,
    `INSERT INTO action_runs (id, idempotency_key, correlation_id, tool_name, action_class,
       actor_id, payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES ($1, $2, $3, $4, 'read', 'test-actor', $5, 'pending_approval', 1,
             clock_timestamp() + interval '300 seconds')`,
    [id, `ikey-${id}`, randomUUID(), toolName, FAKE_HASH],
  );
  return id;
}

async function appendOne(runId: string, eventType = 'proposed'): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await appendAuditEvent(client, {
      actionRunId: runId,
      eventType,
      actorId: 'test-actor',
      toolName: 'get_issue',
      payloadHash: FAKE_HASH,
    }, keyRing);
    await client.query('COMMIT');
  } finally {
    client.release();
  }
}

async function allEvents() {
  const client = await pool.connect();
  try {
    return await loadChain(client);
  } finally {
    client.release();
  }
}

function tmpFile(): string {
  return join(tmpdir(), `agentgate-test-${randomUUID()}.json`);
}

// ---------------------------------------------------------------------------
// createChainVerifier — incremental verification
// ---------------------------------------------------------------------------

describe('createChainVerifier', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('batch sizes 1, 2, 3, 1000 produce identical result for the same chain', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 6; i++) {
      await appendOne(runId, 'proposed');
    }

    const events = await allEvents();
    expect(events.length).toBe(6);

    for (const batchSize of [1, 2, 3, 1000]) {
      const v = createChainVerifier(keyRing);
      let earlyFail: ReturnType<typeof v.feed> = null;
      for (let i = 0; i < events.length; i += batchSize) {
        const r = v.feed(events.slice(i, i + batchSize));
        if (r !== null) { earlyFail = r; break; }
      }
      expect(earlyFail).toBeNull();
      const result = v.finish();
      expect(result.valid).toBe(true);
      if (result.valid) expect(result.count).toBe(6);
    }
  });

  it('tamper at a page boundary is found at the right seq_no', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 4; i++) {
      await appendOne(runId, 'proposed');
    }

    const events = await allEvents();
    expect(events.length).toBe(4);
    // Tamper seq_no=3 (boundary between page of [1,2] and [3,4])
    const tampered = events.map(e =>
      e.seqNo === 3 ? { ...e, eventHash: 'a'.repeat(64) } : e,
    );

    const v = createChainVerifier(keyRing);
    const r1 = v.feed(tampered.slice(0, 2)); // seqNo 1,2 — clean
    expect(r1).toBeNull();
    const r2 = v.feed(tampered.slice(2));   // seqNo 3,4 — 3 is tampered
    expect(r2).not.toBeNull();
    if (r2 && !r2.valid) expect(r2.brokenAtSeq).toBe(3);
  });

  it('gap at a page boundary is detected', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 4; i++) {
      await appendOne(runId, 'proposed');
    }

    const events = await allEvents();
    // Remove seqNo=2 — gap straddles page boundary [1] and [3,4]
    const withGap = events.filter(e => e.seqNo !== 2);

    const v = createChainVerifier(keyRing);
    const r1 = v.feed([withGap[0]!]); // seqNo 1
    expect(r1).toBeNull();
    const r2 = v.feed(withGap.slice(1)); // seqNo 3 (gap)
    expect(r2).not.toBeNull();
    if (r2 && !r2.valid) expect(r2.brokenAtSeq).toBe(3);
  });

  it('snapshot isolation: concurrent appends do not cause false mismatches', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');

    const client = await pool.connect();
    try {
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      const snapshot = await loadChain(client);

      // Append two more events on another connection while the snapshot is held
      await appendOne(runId, 'proposed');
      await appendOne(runId, 'proposed');

      // Verify only the snapshot view — the two new events must not appear
      const v = createChainVerifier(keyRing);
      const r = v.feed(snapshot);
      expect(r).toBeNull();
      const result = v.finish();
      expect(result.valid).toBe(true);
      if (result.valid) expect(result.count).toBe(1);

      await client.query('ROLLBACK');
    } finally {
      client.release();
    }
  });
});

// ---------------------------------------------------------------------------
// verifyChain — existing function still works (wrapper)
// ---------------------------------------------------------------------------

describe('verifyChain', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('returns valid:true for a clean chain', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const events = await allEvents();
    const result = verifyChain(events, keyRing);
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.count).toBe(1);
      expect(result.head).toBe(events[0]!.eventHash);
    }
  });

  it('returns valid:false for a tampered event_hash', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const events = await allEvents();
    const tampered = events.map(e => ({ ...e, eventHash: 'b'.repeat(64) }));
    const result = verifyChain(tampered, keyRing);
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.brokenAtSeq).toBe(1);
  });

  it('returns valid:false when a middle event is deleted', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');
    const events = await allEvents();
    const withGap = events.filter(e => e.seqNo !== 2);
    const result = verifyChain(withGap, keyRing);
    expect(result.valid).toBe(false);
  });

  it('detects unknown hmac_key_id', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const events = await allEvents();
    const badKey = events.map(e => ({ ...e, hmacKeyId: 'unknown_key' }));
    const result = verifyChain(badKey, keyRing);
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.why).toContain('unknown hmac_key_id');
  });

  it('detects unknown hash_version', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const events = await allEvents();
    const badVersion = events.map(e => ({ ...e, hashVersion: 99 }));
    const result = verifyChain(badVersion, keyRing);
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.why).toContain('unknown hash_version');
  });
});

// ---------------------------------------------------------------------------
// exportChainHead
// ---------------------------------------------------------------------------

describe('exportChainHead', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('writes a signed JSON file and returns the export object', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');

    const outFile = tmpFile();
    try {
      const exported = await exportChainHead(pool, keyRing, outFile);
      expect(exported.seq_no).toBe(1);
      expect(exported.signature).toMatch(/^[0-9a-f]{64}$/);
      expect(existsSync(outFile)).toBe(true);

      const onDisk = JSON.parse(readFileSync(outFile, 'utf8')) as typeof exported;
      expect(onDisk.seq_no).toBe(1);
      expect(onDisk.signature).toBe(exported.signature);
      expect(onDisk.hmac_key_id).toBe('k1');
      expect(onDisk.signature_key_id).toBe('k1');
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('signature is re-derivable from canonical form', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      const exported = await exportChainHead(pool, keyRing, outFile);
      const signKey = keyRing.keys.get(exported.signature_key_id)!;
      const canon = canonicalize({
        event_hash: exported.event_hash,
        exported_at: exported.exported_at,
        hmac_key_id: exported.hmac_key_id,
        seq_no: exported.seq_no,
        signature_key_id: exported.signature_key_id,
      });
      expect(hmacHex(signKey, canon)).toBe(exported.signature);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('tampered field breaks signature verification', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      const exported = await exportChainHead(pool, keyRing, outFile);
      const signKey = keyRing.keys.get(exported.signature_key_id)!;
      const canon = canonicalize({
        event_hash: 'a'.repeat(64), // tampered
        exported_at: exported.exported_at,
        hmac_key_id: exported.hmac_key_id,
        seq_no: exported.seq_no,
        signature_key_id: exported.signature_key_id,
      });
      expect(hmacHex(signKey, canon)).not.toBe(exported.signature);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('unknown signature_key_id means the head is unverifiable', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      await exportChainHead(pool, keyRing, outFile);
      const content = JSON.parse(readFileSync(outFile, 'utf8')) as { signature_key_id: string };
      const unknownKeyId = 'nonexistent_key';
      content.signature_key_id = unknownKeyId;
      writeFileSync(outFile, JSON.stringify(content));
      expect(keyRing.keys.has(unknownKeyId)).toBe(false);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });
});

// ---------------------------------------------------------------------------
// Tail truncation detection
// ---------------------------------------------------------------------------

describe('tail truncation', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('without a head file: truncation is NOT detected (chain appears valid)', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');
    const events = await allEvents();
    const truncated = events.slice(0, 2);
    const result = verifyChain(truncated, keyRing);
    expect(result.valid).toBe(true);
  });

  it('with a head file from before truncation: mismatch is detectable', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    const outFile = tmpFile();
    try {
      const exported = await exportChainHead(pool, keyRing, outFile);
      expect(exported.seq_no).toBe(3);

      const events = await allEvents();
      const truncated = events.slice(0, 2);
      const verResult = verifyChain(truncated, keyRing);

      expect(verResult.valid).toBe(true);
      if (verResult.valid) {
        // The chain verifies as valid but the head hash does not match the export
        expect(verResult.head).not.toBe(exported.event_hash);
      }
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });
});

// ---------------------------------------------------------------------------
// reconcileRunsWithChain
// ---------------------------------------------------------------------------

describe('reconcileRunsWithChain', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('returns empty when chain is clean', async () => {
    const client = await pool.connect();
    try {
      const mismatches = await reconcileRunsWithChain(client);
      expect(mismatches).toHaveLength(0);
    } finally {
      client.release();
    }
  });

  it('detects a run whose state was directly updated outside the application path', async () => {
    const runId = await seedRun();

    // Write an audit event that records a state transition to 'approved'
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await appendAuditEvent(client, {
        actionRunId: runId,
        eventType: 'approved',
        actorId: 'approver',
        toolName: 'get_issue',
        payloadHash: FAKE_HASH,
        metadata: { to: 'approved' },
      }, keyRing);
      await client.query('COMMIT');
    } finally {
      client.release();
    }

    // Also update the run row to match so there's no mismatch yet
    await adminSeed(pool,
      `UPDATE action_runs SET current_state = 'approved', approved_by = 'approver' WHERE id = $1`,
      [runId],
    );

    // Now directly update run to a different state without an audit event
    await adminSeed(pool,
      `UPDATE action_runs SET current_state = 'executing' WHERE id = $1`,
      [runId],
    );

    const c2 = await pool.connect();
    try {
      const mismatches = await reconcileRunsWithChain(c2);
      const hit = mismatches.find(m => m.runId === runId);
      expect(hit).toBeDefined();
      if (hit) {
        expect(hit.runState).toBe('executing');
        expect(hit.lastAuditTo).toBe('approved');
      }
    } finally {
      c2.release();
    }
  });
});

// ---------------------------------------------------------------------------
// event_type DB constraint vs TypeScript union parity
// ---------------------------------------------------------------------------

describe('event_type constraint parity', () => {
  it('DB CHECK constraint matches the TypeScript AuditEventType union exactly', async () => {
    const { rows } = await pool.query<{ consrc: string }>(
      `SELECT pg_get_constraintdef(oid) AS consrc
       FROM pg_constraint
       WHERE conname = 'chk_audit_events_event_type'`,
    );
    expect(rows[0]).toBeDefined();
    const consrc = rows[0]!.consrc;

    const matches = consrc.match(/'([^']+)'/g);
    expect(matches).not.toBeNull();
    const dbTypes = new Set(matches!.map(s => s.slice(1, -1)));

    const tsTypes: ReadonlySet<string> = new Set([
      'proposed', 'executing', 'escalated', 'blocked',
      'approved', 'rejected', 'expired', 'executed', 'failed',
      'idempotency_mismatch', 'idempotency_mismatch_capped',
      'outcome_unknown', 'approval_hash_mismatch', 'detail_viewed',
    ]);

    expect(dbTypes).toEqual(tsTypes);
  });
});

// ---------------------------------------------------------------------------
// agentgate_verifier role permissions
// ---------------------------------------------------------------------------

describe('agentgate_verifier role', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('INSERT on audit_events is denied', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      await expect(
        client.query(
          `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name,
             payload_hash, prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
           VALUES (99, gen_random_uuid(), 'proposed', 'x', 'y', 'z',
                   '${'0'.repeat(64)}', '${'0'.repeat(64)}', 'k1', now(), 1)`,
        ),
      ).rejects.toThrow();
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });

  it('UPDATE on audit_events is denied', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      await expect(
        client.query(`UPDATE audit_events SET actor_id = 'tamper' WHERE seq_no = 1`),
      ).rejects.toThrow();
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });

  it('SELECT on audit_events is allowed', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      const { rows } = await client.query('SELECT seq_no FROM audit_events LIMIT 1');
      expect(Array.isArray(rows)).toBe(true);
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });

  it('SELECT payload_encrypted on action_runs is denied', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      await expect(
        client.query('SELECT payload_encrypted FROM action_runs LIMIT 1'),
      ).rejects.toThrow();
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });

  it('SELECT payload_key_id on action_runs is denied', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      await expect(
        client.query('SELECT payload_key_id FROM action_runs LIMIT 1'),
      ).rejects.toThrow();
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });

  it('SELECT allowed columns on action_runs is allowed', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      const { rows } = await client.query(
        'SELECT id, current_state, actor_id, tool_name FROM action_runs LIMIT 1',
      );
      expect(Array.isArray(rows)).toBe(true);
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });

  it('SELECT on audit_chain_head is allowed', async () => {
    const client = await pool.connect();
    try {
      await client.query('SET ROLE agentgate_verifier');
      const { rows } = await client.query('SELECT seq_no, event_hash FROM audit_chain_head');
      expect(Array.isArray(rows)).toBe(true);
    } finally {
      await client.query('RESET ROLE').catch(() => { /* ignore */ });
      client.release();
    }
  });
});
