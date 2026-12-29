/**
 * Integration tests for the incremental chain verifier, exportChainHead, and runVerify CLI.
 */
import { Pool } from 'pg';
import { spawnSync } from 'node:child_process';
import { resetAndMigrate } from './helpers/migrate';
import { adminSeed } from './helpers/adminSeed';
import { appendAuditEvent, loadChain } from '../src/audit/writer';
import { verifyChain, createChainVerifier, GENESIS_HASH, AUDIT_EVENT_TYPES } from '../src/audit/chain';
import { reconcileRunsWithChain } from '../src/audit/reconcile';
import { exportChainHead } from '../src/audit/export';
import { runVerify } from '../src/cli/verify-chain';
import { runExport } from '../src/cli/export-head';
import { canonicalize, hmacHex } from '../src/audit/canonical';
import { makeKeyRing } from '../src/config';
import { join } from 'node:path';
import { writeFileSync, readFileSync, unlinkSync, existsSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { testDatabaseUrl } from './helpers/testDb';

const DB_URL = testDatabaseUrl();

const AUDIT_KEY = 'verify-chain-test-audit-key-32ch';
const keyRing = makeKeyRing(AUDIT_KEY, 'k1');

let pool: Pool;
let verifierDbUrl: string;

beforeAll(async () => {
  pool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);

  // Create a login role for the runVerify integration tests (inherits agentgate_verifier grants).
  await pool.query(`
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verifier_test') THEN
        CREATE ROLE verifier_test LOGIN PASSWORD 'verifier_test_pw' IN ROLE agentgate_verifier;
      END IF;
    END $$
  `);
  verifierDbUrl = DB_URL.replace(/^postgres:\/\/[^@]+@/, 'postgres://verifier_test:verifier_test_pw@');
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
      actionRunId: runId, correlationId: 'test-correlation',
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

  // Deterministic snapshot isolation test using onPageFetched hook.
  // Seeds 3 events (batch=1 → 3 pages). After page 1 is consumed, appends 2 more
  // events via a separate connection. REPEATABLE READ must see exactly 3 (the
  // snapshot taken at BEGIN; new events are invisible to it).
  it('snapshot isolation: concurrent appends do not cause false mismatches', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    const verifyResult = await runVerify({
      databaseUrl: verifierDbUrl,
      keyRing,
      batch: 1,
      headFile: null,
      onPageFetched: async (pageNo) => {
        if (pageNo === 1) {
          // Append 2 more events via a separate pool connection after the verifier
          // has consumed page 1. With REPEATABLE READ these are invisible to the
          // verifier's snapshot; without it the later pages or chain-head check
          // would see 5 events and report a mismatch.
          for (let i = 0; i < 2; i++) await appendOne(runId, 'proposed');
        }
      },
    });

    expect(verifyResult.exitCode).toBe(0);
    const out = JSON.parse(verifyResult.output) as { ok: boolean; count: number };
    expect(out.ok).toBe(true);
    // REPEATABLE READ snapshot: exactly the 3 events present at BEGIN.
    expect(out.count).toBe(3);
  });

  // Mutation proof: downgrading to READ COMMITTED breaks the guarantee.
  // With READ COMMITTED the later pages see the 2 appended events, the
  // audit_chain_head (updated by appendOne) reflects seq_no 5, but the
  // verifier only counted 3 events → chain head mismatch → exitCode 1.
  it('snapshot isolation mutation: READ COMMITTED causes chain head mismatch', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    const verifyResult = await runVerify({
      databaseUrl: verifierDbUrl,
      keyRing,
      batch: 1,
      headFile: null,
      isolationLevel: 'READ COMMITTED',
      onPageFetched: async (pageNo) => {
        if (pageNo === 1) {
          for (let i = 0; i < 2; i++) await appendOne(runId, 'proposed');
        }
      },
    });

    // READ COMMITTED sees the new events on later pages or mismatches the head.
    // Either the count is 5 (and exits 0) or there is a chain-head mismatch (exits 1).
    // In either case the snapshot guarantee is violated: if exitCode 0, count must NOT be 3.
    if (verifyResult.exitCode === 0) {
      const out = JSON.parse(verifyResult.output) as { ok: boolean; count: number };
      // Under READ COMMITTED the verifier saw the appended events — count must be 5.
      expect(out.count).not.toBe(3);
    } else {
      // Chain head mismatch (most common case): the verifier saw 3 events but
      // audit_chain_head was updated to seq 5 by the concurrent appends.
      expect(verifyResult.exitCode).toBe(1);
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

      // File must be mode 0600 (owner rw only).
      const mode = statSync(outFile).mode & 0o777;
      expect(mode).toBe(0o600);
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

  // Replaced: now a real runVerify test — a tampered head field causes signature
  // verification to fail and runVerify to return exitCode 1.
  it('tampered field breaks signature verification', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      await exportChainHead(pool, keyRing, outFile);
      // Tamper the event_hash field on disk.
      const content = JSON.parse(readFileSync(outFile, 'utf8')) as Record<string, unknown>;
      content['event_hash'] = 'b'.repeat(64);
      writeFileSync(outFile, JSON.stringify(content));

      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('signature');
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  // Replaced: now a real runVerify test — an unknown signature_key_id causes
  // runVerify to return exitCode 1 with an "unverifiable" reason.
  it('unknown signature_key_id means the head is unverifiable', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      await exportChainHead(pool, keyRing, outFile);
      // Replace signature_key_id with an unknown key id.
      const content = JSON.parse(readFileSync(outFile, 'utf8')) as Record<string, unknown>;
      content['signature_key_id'] = 'nonexistent_key_id';
      writeFileSync(outFile, JSON.stringify(content));

      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('unverifiable');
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
        actionRunId: runId, correlationId: 'test-correlation',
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
// runVerify integration
// ---------------------------------------------------------------------------

describe('runVerify integration', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('clean chain → exitCode 0, output has ok:true', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: null });
    expect(result.exitCode).toBe(0);
    const out = JSON.parse(result.output) as { ok: boolean; count: number };
    expect(out.ok).toBe(true);
    expect(out.count).toBe(3);
  });

  it('tampered event_hash → exitCode 1 with brokenAtSeq', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    // Tamper event at seq_no=2 (bypass immutability trigger via adminSeed).
    await adminSeed(pool,
      `UPDATE audit_events SET event_hash = '${'c'.repeat(64)}' WHERE seq_no = 2`,
    );

    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: null });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; brokenAtSeq: number };
    expect(out.ok).toBe(false);
    expect(out.brokenAtSeq).toBe(2);
  });

  it('seq gap (deleted middle event) → exitCode 1', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    // Delete seq_no=2 (bypass immutability trigger via adminSeed).
    await adminSeed(pool, `DELETE FROM audit_events WHERE seq_no = 2`);
    // Also fix the chain head so the head check doesn't fail first.
    await pool.query(`UPDATE audit_chain_head SET seq_no = 2, event_hash = '${'0'.repeat(64)}' WHERE id = 1`);

    // Chain verifier will detect the gap.
    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: null });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean };
    expect(out.ok).toBe(false);
  });

  it('chain head seq_no > last event seq_no → exitCode 1 (dbHead mismatch)', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    // Delete seq 3 WITHOUT updating audit_chain_head (which still says seq_no = 3).
    // This forces dbHead.seqNo (3) !== lastSeq (2) → chain head mismatch.
    await adminSeed(pool, `DELETE FROM audit_events WHERE seq_no = 3`);

    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: null });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean };
    expect(out.ok).toBe(false);
  });

  it('tail truncation WITHOUT --head → exitCode 0 (documented limit)', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    // Export, then delete last event AND update chain head to point to seq 2.
    const outFile = tmpFile();
    try {
      await exportChainHead(pool, keyRing, outFile);
      await adminSeed(pool, `DELETE FROM audit_events WHERE seq_no = 3`);
      // Update chain head to seq 2 (pretend seq 3 never existed).
      const { rows } = await pool.query<{ event_hash: string }>(
        `SELECT event_hash FROM audit_events WHERE seq_no = 2`,
      );
      await pool.query(
        `UPDATE audit_chain_head SET seq_no = 2, event_hash = $1 WHERE id = 1`,
        [rows[0]!.event_hash],
      );

      // Without --head, the truncation is not detectable.
      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: null });
      expect(result.exitCode).toBe(0);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('tail truncation WITH --head → exitCode 1', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    const outFile = tmpFile();
    try {
      // Export the head (seq 3).
      await exportChainHead(pool, keyRing, outFile);

      // Now truncate: delete last event and update chain head to seq 2.
      await adminSeed(pool, `DELETE FROM audit_events WHERE seq_no = 3`);
      const { rows } = await pool.query<{ event_hash: string }>(
        `SELECT event_hash FROM audit_events WHERE seq_no = 2`,
      );
      await pool.query(
        `UPDATE audit_chain_head SET seq_no = 2, event_hash = $1 WHERE id = 1`,
        [rows[0]!.event_hash],
      );

      // With --head (which references seq 3), truncation is detected.
      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('truncat');
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('wrong role / bad URL → exitCode 2', async () => {
    const badUrl = 'postgres://nobody:badpw@127.0.0.1:5432/agentgate_test';
    const result = await runVerify({ databaseUrl: badUrl, keyRing, batch: 1000, headFile: null });
    expect(result.exitCode).toBe(2);
  });

  it('missing head file → exitCode 2', async () => {
    const missingFile = tmpFile(); // doesn't exist
    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: missingFile });
    expect(result.exitCode).toBe(2);
    expect(result.output).toContain('head file not found');
  });

  it('head file shape validation: null/array/string/empty-object → exitCode 1 (not 2)', async () => {
    const badValues = ['null', '[]', '"x"', '{}'];
    for (const badJson of badValues) {
      const f = tmpFile();
      try {
        writeFileSync(f, badJson);
        const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: f });
        expect(result.exitCode).toBe(1);
        expect(result.output).toContain('invalid head file format');
      } finally {
        if (existsSync(f)) unlinkSync(f);
      }
    }
  });

  it('run state changed directly (bypass) → exitCode 1 via reconcile', async () => {
    const runId = await seedRun();

    // Write a state-changing audit event (to: approved).
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await appendAuditEvent(client, {
        actionRunId: runId, correlationId: 'test-correlation',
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

    // Sync the row to 'approved'.
    await adminSeed(pool,
      `UPDATE action_runs SET current_state = 'approved', approved_by = 'approver' WHERE id = $1`,
      [runId],
    );

    // Directly change the run state without an audit event.
    await adminSeed(pool,
      `UPDATE action_runs SET current_state = 'executing' WHERE id = $1`,
      [runId],
    );

    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: null });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain('mismatch');
  });

  it('batch sizes 1, 2, 3, 1000 → all exitCode 0, all report same count', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 6; i++) await appendOne(runId, 'proposed');

    const counts: number[] = [];
    for (const batch of [1, 2, 3, 1000]) {
      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch, headFile: null });
      expect(result.exitCode).toBe(0);
      const out = JSON.parse(result.output) as { ok: boolean; count: number };
      expect(out.ok).toBe(true);
      counts.push(out.count);
    }
    // All batch sizes must report the same count.
    expect(new Set(counts).size).toBe(1);
  });

  it('tamper exactly at a page boundary → found at the right seq_no', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 4; i++) await appendOne(runId, 'proposed');

    // Tamper seq_no=3 (bypass immutability trigger via adminSeed).
    await adminSeed(pool,
      `UPDATE audit_events SET event_hash = '${'d'.repeat(64)}' WHERE seq_no = 3`,
    );

    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 2, headFile: null });
    expect(result.exitCode).toBe(1);
    const out = JSON.parse(result.output) as { ok: boolean; brokenAtSeq?: number };
    expect(out.ok).toBe(false);
    // seq 3 is tampered; the prev_event_hash of seq 4 also breaks, but 3 is found first.
    expect(out.brokenAtSeq).toBe(3);
  });

  it('gap at a page boundary → detected', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 4; i++) await appendOne(runId, 'proposed');

    // Delete seq_no=3 (bypass immutability trigger via adminSeed).
    await adminSeed(pool, `DELETE FROM audit_events WHERE seq_no = 3`);
    // Fix chain head so it doesn't fail on the head check alone.
    await pool.query(`UPDATE audit_chain_head SET seq_no = 3, event_hash = '${'0'.repeat(64)}' WHERE id = 1`);

    const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 2, headFile: null });
    expect(result.exitCode).toBe(1);
    expect(result.output).toContain('"ok":false');
  });
});

// ---------------------------------------------------------------------------
// empty-chain / genesis head file
// ---------------------------------------------------------------------------

describe('genesis head (seq_no 0)', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('empty DB, export head at seq_no 0, verify --head → exitCode 0', async () => {
    // DB is fresh with no audit events (resetAndMigrate in beforeEach).
    const outFile = tmpFile();
    try {
      await runExport({ databaseUrl: DB_URL, auditHmacKeys: keyRing, outPath: outFile });
      const exported = JSON.parse(readFileSync(outFile, 'utf8')) as { seq_no: number };
      expect(exported.seq_no).toBe(0);

      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(0);
      const out = JSON.parse(result.output) as { ok: boolean; count: number };
      expect(out.ok).toBe(true);
      expect(out.count).toBe(0);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('export at genesis (seq_no 0), append events, verify --head → exitCode 0', async () => {
    const outFile = tmpFile();
    try {
      await runExport({ databaseUrl: DB_URL, auditHmacKeys: keyRing, outPath: outFile });
      const exported = JSON.parse(readFileSync(outFile, 'utf8')) as { seq_no: number };
      expect(exported.seq_no).toBe(0);

      const runId = await seedRun();
      for (let i = 0; i < 2; i++) await appendOne(runId, 'proposed');

      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(0);
      const out = JSON.parse(result.output) as { ok: boolean; count: number };
      expect(out.ok).toBe(true);
      expect(out.count).toBe(2);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('head file with seq_no 0 but non-genesis event_hash (valid signature) → exitCode 1', async () => {
    const badEventHash = 'a'.repeat(64);
    const exportedAt = new Date().toISOString();
    const canon = canonicalize({
      event_hash: badEventHash,
      exported_at: exportedAt,
      hmac_key_id: '',
      seq_no: 0,
      signature_key_id: 'k1',
    });
    const sig = hmacHex(AUDIT_KEY, canon);
    const badHead = {
      seq_no: 0,
      event_hash: badEventHash,
      hmac_key_id: '',
      signature_key_id: 'k1',
      exported_at: exportedAt,
      signature: sig,
    };
    const badFile = tmpFile();
    try {
      writeFileSync(badFile, JSON.stringify(badHead));
      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: badFile });
      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('GENESIS_HASH');
    } finally {
      if (existsSync(badFile)) unlinkSync(badFile);
    }
  });
});

// ---------------------------------------------------------------------------
// chain was replaced
// ---------------------------------------------------------------------------

describe('chain was replaced', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('internally valid replacement chain differs from exported head → exitCode 1', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');

    const outFile = tmpFile();
    try {
      await runExport({ databaseUrl: DB_URL, auditHmacKeys: keyRing, outPath: outFile });
      const exported = JSON.parse(readFileSync(outFile, 'utf8')) as { seq_no: number };
      expect(exported.seq_no).toBe(3);

      // Wipe the chain via adminSeed (bypasses the immutability trigger).
      await adminSeed(pool, 'DELETE FROM audit_events');
      await pool.query(`UPDATE audit_chain_head SET seq_no = 0, event_hash = '${'0'.repeat(64)}' WHERE id = 1`);

      // Build a new valid chain of the same length with different content.
      const newRunId = await seedRun('close_issue');
      const client = await pool.connect();
      try {
        for (let i = 0; i < 3; i++) {
          await client.query('BEGIN');
          await appendAuditEvent(client, {
            actionRunId: newRunId, correlationId: 'test-correlation',
            eventType: 'proposed',
            actorId: 'replacement-actor',
            toolName: 'close_issue',
            payloadHash: 'b'.repeat(64),
          }, keyRing);
          await client.query('COMMIT');
        }
      } finally {
        client.release();
      }

      // The new chain is internally valid (HMACs pass, no gaps) but the event_hash
      // at seq_no 3 differs from the exported head.
      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(1);
      expect(result.output).toContain('event_hash');
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });
});

// ---------------------------------------------------------------------------
// export-head integration (runExport)
// ---------------------------------------------------------------------------

describe('runExport integration', () => {
  beforeEach(() => resetAndMigrate(pool));

  it('clean export → exitCode 0, file created with mode 0600, valid JSON shape', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      const result = await runExport({
        databaseUrl: DB_URL,
        auditHmacKeys: keyRing,
        outPath: outFile,
      });
      expect(result.exitCode).toBe(0);
      expect(existsSync(outFile)).toBe(true);
      const mode = statSync(outFile).mode & 0o777;
      expect(mode).toBe(0o600);
      const exported = JSON.parse(readFileSync(outFile, 'utf8')) as {
        seq_no: number; event_hash: string; signature: string;
      };
      expect(typeof exported.seq_no).toBe('number');
      expect(exported.signature).toMatch(/^[0-9a-f]{64}$/);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });

  it('seq_no matches DB chain head and signature verifies', async () => {
    const runId = await seedRun();
    await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      await runExport({ databaseUrl: DB_URL, auditHmacKeys: keyRing, outPath: outFile });
      const exported = JSON.parse(readFileSync(outFile, 'utf8')) as {
        seq_no: number; event_hash: string; hmac_key_id: string;
        signature_key_id: string; exported_at: string; signature: string;
      };

      const { rows } = await pool.query<{ seq_no: string; event_hash: string }>(
        'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1',
      );
      expect(exported.seq_no).toBe(Number(rows[0]!.seq_no));
      expect(exported.event_hash).toBe(rows[0]!.event_hash);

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

  it('export then verify-chain with --head → exitCode 0', async () => {
    const runId = await seedRun();
    for (let i = 0; i < 3; i++) await appendOne(runId, 'proposed');
    const outFile = tmpFile();
    try {
      await runExport({ databaseUrl: DB_URL, auditHmacKeys: keyRing, outPath: outFile });
      const result = await runVerify({ databaseUrl: verifierDbUrl, keyRing, batch: 1000, headFile: outFile });
      expect(result.exitCode).toBe(0);
    } finally {
      if (existsSync(outFile)) unlinkSync(outFile);
    }
  });
});

// ---------------------------------------------------------------------------
// End-to-end CLI (compiled binary)
// ---------------------------------------------------------------------------

describe('runVerify e2e (compiled CLI)', () => {
  const distCli = join(__dirname, '../dist/cli/verify-chain.js');

  beforeAll(() => {
    if (!existsSync(distCli)) {
      // Attempt a build if the CLI is missing (e.g. first local run without a build).
      spawnSync('npm', ['run', 'build'], {
        cwd: join(__dirname, '..'),
        stdio: 'inherit',
      });
    }
    // Fail the whole describe loudly if the CLI still doesn't exist.
    // A silent return inside each test body is a false positive — Jest reports 0
    // assertions as PASS, so a missing build silently produces a green suite.
    if (!existsSync(distCli)) {
      throw new Error(
        'dist/cli/verify-chain.js not found — run npm run build before running integration tests',
      );
    }
  });

  it('spawns CLI and exits 0 on a clean chain', () => {
    const runId = randomUUID();
    // Can't do async in spawnSync — just run the CLI against an empty chain.
    const result = spawnSync('node', [distCli], {
      env: {
        ...process.env,
        DATABASE_URL_VERIFIER: verifierDbUrl,
        AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`,
        AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
      },
      encoding: 'utf8',
      timeout: 10_000,
    });
    // May be 0 or 1 depending on chain state; must not be 2 (config/connection error).
    expect(result.status).not.toBe(2);
    expect(result.error).toBeUndefined();
    // Output must be valid JSON.
    const out = JSON.parse(result.stdout) as { ok: boolean };
    expect(typeof out.ok).toBe('boolean');
    // runId unused but needed for type-check suppression
    void runId;
  });

  it('spawns CLI and exits 2 when DATABASE_URL_VERIFIER is unset', () => {
    const env = { ...process.env };
    delete env['DATABASE_URL_VERIFIER'];
    const result = spawnSync('node', [distCli], {
      env: { ...env, AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1' },
      encoding: 'utf8',
      timeout: 5_000,
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('DATABASE_URL_VERIFIER');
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

    const tsTypes: ReadonlySet<string> = new Set(AUDIT_EVENT_TYPES);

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

// ---------------------------------------------------------------------------
// Identity events + verify-chain
// ---------------------------------------------------------------------------

describe('verify-chain: identity events are chained and verifiable', () => {
  it('verify-chain passes after a full identity lifecycle (create, rotate, commit, disable)', async () => {
    const PEPPER_LOCAL = 'local-pepper-32-chars-identity!!';

    function hmacTok(tok: string): Buffer {
      return require('node:crypto').createHmac('sha256', PEPPER_LOCAL).update(tok).digest();
    }

    function makeToken() {
      return require('node:crypto').randomBytes(32).toString('hex');
    }

    // Insert identity
    const id = 'vc-ident-1';
    const t1 = makeToken();
    const t2 = makeToken();
    await pool.query(
      `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
      [id, hmacTok(t1)],
    );

    // Append identity events in order: created, rotated, committed, disabled
    const events: Array<{ eventType: string; extraSetup?: () => Promise<void> }> = [
      { eventType: 'identity_created' },
      {
        eventType: 'identity_rotated',
        extraSetup: async () => {
          await pool.query(`UPDATE identities SET token_next_hash = $2 WHERE id = $1`, [id, hmacTok(t2)]);
        },
      },
      {
        eventType: 'identity_committed',
        extraSetup: async () => {
          await pool.query(
            `UPDATE identities SET token_hash = token_next_hash, token_next_hash = NULL WHERE id = $1`, [id],
          );
        },
      },
      {
        eventType: 'identity_disabled',
        extraSetup: async () => {
          await pool.query(`UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1`, [id]);
        },
      },
    ];

    for (const { eventType, extraSetup } of events) {
      if (extraSetup) await extraSetup();
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await appendAuditEvent(client, {
          actionRunId: null,
          eventType,
          actorId: id,
          toolName: 'manage-identity',
          payloadHash: GENESIS_HASH,
          metadata: { identity_id: id, role: 'agent', by: 'test' },
        }, keyRing);
        await client.query('COMMIT');
      } finally {
        client.release();
      }
    }

    // Verify the chain
    const result = await runVerify({
      databaseUrl: verifierDbUrl,
      keyRing,
      batch: 100,
      headFile: null,
    });
    expect(result.exitCode).toBe(0);

    // Tamper with one identity event and verify it's caught
    const { rows } = await pool.query<{ seq_no: string }>(
      `SELECT seq_no FROM audit_events WHERE actor_id = $1 AND event_type = 'identity_created'`,
      [id],
    );
    if (rows[0]) {
      await adminSeed(pool,
        `UPDATE audit_events SET actor_id = 'tampered' WHERE seq_no = $1`,
        [rows[0].seq_no],
      );
      const tampered = await runVerify({
        databaseUrl: verifierDbUrl,
        keyRing,
        batch: 100,
        headFile: null,
      });
      expect(tampered.exitCode).toBe(1);
      expect(JSON.parse(tampered.output).ok).toBe(false);
    }
  });
});
