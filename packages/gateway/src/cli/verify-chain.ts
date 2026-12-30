/**
 * verify-chain: streaming audit chain verifier.
 *
 * Reads DATABASE_URL_VERIFIER to connect as the read-only agentgate_verifier role.
 * Runs inside a single REPEATABLE READ READ ONLY transaction for a consistent snapshot.
 *
 * Exit codes:
 *   0 — chain is valid, reconcile clean (JSON on stdout)
 *   1 — verification failed (JSON on stdout)
 *   2 — usage / config / connection error (never connected to DB)
 *   3 — could not complete after connecting (e.g. query error, terminated mid-run)
 */

import { readFileSync, existsSync } from 'node:fs';
import { Pool } from 'pg';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { pinnedConnection } from '../db/session';
import { ringProblem } from '../audit/keyRegistry';
import { chainedEventFromRow, createChainVerifier, GENESIS_HASH } from '../audit/chain';
import type { ChainedEvent } from '../audit/chain';
import { reconcileRunsWithChain } from '../audit/reconcile';
import type { ChainHeadExport } from '../audit/export';
import { canonicalize, hmacHex } from '../audit/canonical';
import type { KeyRing } from '../config';

// ---------------------------------------------------------------------------
// Parse argv
// ---------------------------------------------------------------------------

function parseArgs(argv: string[]): { batch: number; headFile: string | null } | null {
  let batch = 1000;
  let headFile: string | null = null;
  const args = argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--batch' && i + 1 < args.length) {
      batch = Number(args[++i]);
      if (!Number.isInteger(batch) || batch < 1) return null;
    } else if (args[i] === '--head' && i + 1 < args.length) {
      headFile = args[++i] ?? null;
    } else {
      return null;
    }
  }
  return { batch, headFile };
}

// ---------------------------------------------------------------------------
// Load audit key ring from env (AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID)
// ---------------------------------------------------------------------------

function loadKeyRing(): KeyRing<string> | string {
  const keysStr = (process.env['AUDIT_HMAC_KEYS'] ?? '').trim();
  const activeId = (process.env['AUDIT_HMAC_ACTIVE_KEY_ID'] ?? '').trim();
  if (!keysStr || !activeId) return 'AUDIT_HMAC_KEYS and AUDIT_HMAC_ACTIVE_KEY_ID must be set';
  const keys = new Map<string, string>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) return `AUDIT_HMAC_KEYS: malformed entry (expected id:key)`;
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1);
    if (raw.length < 32) return `AUDIT_HMAC_KEYS: key for ID '${id}' must be at least 32 characters`;
    keys.set(id, raw);
  }
  if (!keys.has(activeId)) return `AUDIT_HMAC_ACTIVE_KEY_ID '${activeId}' is not in AUDIT_HMAC_KEYS`;
  return { keys, activeKeyId: activeId };
}

// ---------------------------------------------------------------------------
// Head file shape validation
// ---------------------------------------------------------------------------

function isChainHeadExport(v: unknown): v is ChainHeadExport {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const p = v as Record<string, unknown>;
  return (
    typeof p['seq_no'] === 'number' &&
    typeof p['event_hash'] === 'string' &&
    typeof p['hmac_key_id'] === 'string' &&
    typeof p['signature_key_id'] === 'string' &&
    typeof p['exported_at'] === 'string' &&
    typeof p['signature'] === 'string'
  );
}

// ---------------------------------------------------------------------------
// runVerify — testable core logic
// ---------------------------------------------------------------------------

export interface RunVerifyOpts {
  databaseUrl: string;
  keyRing: KeyRing<string>;
  batch: number;
  headFile: string | null;
  /**
   * Called after each page is successfully fed to the chain verifier.
   * Receives the 1-based page number. Never called by the real CLI main().
   * Used in tests to inject concurrent writes after a known page boundary
   * so the REPEATABLE READ isolation guarantee can be tested deterministically.
   */
  onPageFetched?: (pageNo: number) => Promise<void>;
  /**
   * Transaction isolation level. Defaults to 'REPEATABLE READ'.
   * Settable in tests to verify the snapshot guarantee is load-bearing.
   */
  isolationLevel?: 'REPEATABLE READ' | 'READ COMMITTED';
}

export interface RunVerifyResult {
  exitCode: 0 | 1 | 2 | 3;
  /** JSON string for stdout (exitCode 0/1) or error message for stderr (exitCode 2/3). */
  output: string;
}

export async function runVerify(opts: RunVerifyOpts): Promise<RunVerifyResult> {
  const { databaseUrl, keyRing, batch, headFile, onPageFetched, isolationLevel = 'REPEATABLE READ' } = opts;

  // Load and verify head file before connecting to DB.
  let exportedHead: ChainHeadExport | null = null;
  if (headFile !== null) {
    if (!existsSync(headFile)) {
      return { exitCode: 2, output: `head file not found: ${headFile}` };
    }
    let content: string;
    try {
      content = readFileSync(headFile, 'utf8');
    } catch (e) {
      return { exitCode: 2, output: `cannot read head file: ${(e as Error).message}` };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(content);
    } catch {
      return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'invalid head file format' }) };
    }
    if (!isChainHeadExport(parsed)) {
      return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'invalid head file format' }) };
    }
    const sigKey = keyRing.keys.get(parsed.signature_key_id);
    if (!sigKey) {
      return { exitCode: 1, output: JSON.stringify({ ok: false, reason: `unverifiable head: unknown signature_key_id '${parsed.signature_key_id}'` }) };
    }
    const canonical = canonicalize({
      event_hash: parsed.event_hash,
      exported_at: parsed.exported_at,
      hmac_key_id: parsed.hmac_key_id,
      seq_no: parsed.seq_no,
      signature_key_id: parsed.signature_key_id,
    });
    if (hmacHex(sigKey, canonical) !== parsed.signature) {
      return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'head file: signature verification failed (tampered)' }) };
    }
    if (parsed.seq_no === 0) {
      // Genesis head: no events existed at export time.
      // The only valid event_hash for a genesis head is GENESIS_HASH.
      if (parsed.event_hash !== GENESIS_HASH) {
        return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'head file seq_no is 0 but event_hash is not GENESIS_HASH' }) };
      }
      // Genesis head is valid — the chain may have grown since export. Skip the event lookup.
      // exportedHead stays null so the event-lookup block below is skipped entirely.
    } else {
      exportedHead = parsed;
    }
  }

  const pool = new Pool({ ...pinnedConnection(databaseUrl), max: 1, ...CLI_POOL_OPTIONS });
  // A connection that dies while idle in the pool must not crash the CLI; it is finishing anyway.
  pool.on('error', () => { /* ignore */ });
  let connected = false;
  try {
    return await withClient(pool, async client => {
      connected = true;
      // A ring with a wrong value for a registered id would report genuine events as tampered (migration 031).
      const problem = await ringProblem(client, keyRing);
      if (problem !== null) return { exitCode: 2 as const, output: problem };
      try {
        await client.query(`BEGIN ISOLATION LEVEL ${isolationLevel} READ ONLY`);

        const verifier = createChainVerifier(keyRing);
        // Paged by the stored seq_no text: a value beyond 2^53 - 1 doesn't survive Number().
        let lastSeqText = '0';
        let lastSeq = 0;
        let totalCount = 0;
        let pageNo = 0;

        while (true) {
          const { rows } = await client.query<{
            seq_no: string; action_run_id: string; event_type: string; actor_id: string;
            tool_name: string; payload_hash: string; payload_redacted: unknown;
            metadata: unknown; prev_event_hash: string; event_hash: string;
            hmac_key_id: string; created_at: Date; hash_version: number;
          }>(
            `SELECT seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
                    payload_redacted, metadata, prev_event_hash, event_hash,
                    hmac_key_id, created_at, hash_version
             FROM audit_events
             WHERE seq_no > $1::bigint
             ORDER BY seq_no
             LIMIT $2`,
            [lastSeqText, batch],
          );
          if (rows.length === 0) break;

          const page: ChainedEvent[] = rows.map(chainedEventFromRow);

          const feedResult = verifier.feed(page);
          if (feedResult && !feedResult.valid) {
            await client.query('ROLLBACK');
            return { exitCode: 1, output: JSON.stringify({ ok: false, brokenAtSeq: feedResult.brokenAtSeq, reason: feedResult.why }) };
          }

          lastSeqText = String(rows[rows.length - 1]!.seq_no);
          lastSeq = page[page.length - 1]!.seqNo;
          totalCount += page.length;
          pageNo += 1;
          if (onPageFetched) await onPageFetched(pageNo);
        }

        const chainResult = verifier.finish();
        if (!chainResult.valid) {
          await client.query('ROLLBACK');
          return { exitCode: 1, output: JSON.stringify({ ok: false, brokenAtSeq: chainResult.brokenAtSeq, reason: chainResult.why }) };
        }

        // Compare with audit_chain_head.
        const { rows: headRows } = await client.query<{ seq_no: string; event_hash: string }>(
          'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1',
        );
        if (!headRows[0]) {
          await client.query('ROLLBACK');
          return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'audit_chain_head missing' }) };
        }
        const dbHead = { seqNo: Number(headRows[0].seq_no), eventHash: headRows[0].event_hash };

        if (dbHead.seqNo !== lastSeq) {
          await client.query('ROLLBACK');
          return { exitCode: 1, output: JSON.stringify({ ok: false, reason: `audit_chain_head seq_no ${dbHead.seqNo} does not match last event seq_no ${lastSeq}` }) };
        }
        if (dbHead.eventHash !== chainResult.head) {
          await client.query('ROLLBACK');
          return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'audit_chain_head event_hash does not match computed chain head' }) };
        }

        // Check exported head file (if provided).
        if (exportedHead) {
          if (dbHead.seqNo < exportedHead.seq_no) {
            await client.query('ROLLBACK');
            return { exitCode: 1, output: JSON.stringify({ ok: false, reason: `DB head seq_no ${dbHead.seqNo} is behind exported head seq_no ${exportedHead.seq_no} — tail truncated?` }) };
          }

          // Re-read the event at the exported seq_no to compare hashes.
          const { rows: exportedRows } = await client.query<{ event_hash: string }>(
            'SELECT event_hash FROM audit_events WHERE seq_no = $1',
            [exportedHead.seq_no],
          );
          if (!exportedRows[0]) {
            await client.query('ROLLBACK');
            return { exitCode: 1, output: JSON.stringify({ ok: false, reason: `event at exported seq_no ${exportedHead.seq_no} not found — tail truncated` }) };
          }
          if (exportedRows[0].event_hash !== exportedHead.event_hash) {
            await client.query('ROLLBACK');
            return { exitCode: 1, output: JSON.stringify({ ok: false, reason: `event_hash at seq_no ${exportedHead.seq_no} does not match exported head — chain was replaced` }) };
          }
        }

        // Reconcile runs with chain.
        const mismatches = await reconcileRunsWithChain(client);
        await client.query('ROLLBACK'); // read-only, rollback to release the transaction

        if (mismatches.length > 0) {
          return { exitCode: 1, output: JSON.stringify({ ok: false, reason: 'run/state mismatch detected', mismatches }) };
        }

        return { exitCode: 0, output: JSON.stringify({ ok: true, count: totalCount }) };
      } catch (err) {
        try { await client.query('ROLLBACK'); } catch { /* ignore */ }
        // exitCode 3: could not complete after connecting (e.g. query error, terminated mid-run)
        return { exitCode: 3, output: `Error: ${(err as Error).message}` };
      }
    });
  } catch (err) {
    // 2: could not connect. 3: lost after connecting. Never 0 or 1 (a verdict on the chain).
    return connected
      ? { exitCode: 3, output: `Error: ${(err as Error).message}` }
      : { exitCode: 2, output: `Connection failed: ${(err as Error).message}` };
  } finally {
    await pool.end().catch(() => { /* ignore */ });
  }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const opts = parseArgs(process.argv);
  if (!opts) {
    process.stderr.write('Usage: verify-chain [--batch <n>] [--head <file>]\n');
    process.exit(2);
  }

  const dbUrl = (process.env['DATABASE_URL_VERIFIER'] ?? '').trim();
  if (!dbUrl) {
    process.stderr.write('DATABASE_URL_VERIFIER not set\n');
    process.exit(2);
  }

  const keyRingResult = loadKeyRing();
  if (typeof keyRingResult === 'string') {
    process.stderr.write(keyRingResult + '\n');
    process.exit(2);
  }

  const result = await runVerify({
    databaseUrl: dbUrl,
    keyRing: keyRingResult,
    batch: opts.batch,
    headFile: opts.headFile,
  });

  if (result.exitCode === 2 || result.exitCode === 3) {
    process.stderr.write(result.output + '\n');
  } else {
    process.stdout.write(result.output + '\n');
  }
  process.exit(result.exitCode);
}

if (require.main === module) {
  main().catch((err: unknown) => {
    process.stderr.write(`Fatal: ${(err as Error).message}\n`);
    process.exit(2);
  });
}
