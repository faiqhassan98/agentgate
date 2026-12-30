/**
 * export-head: writes the current audit chain head to a signed JSON file.
 *
 * Uses DATABASE_URL_VERIFIER (the agentgate_verifier read-only role — SELECT on
 * audit_chain_head and audit_events is sufficient; full gateway access is not needed).
 *
 * Usage: export-head --out <file>
 *
 * Exit codes:
 *   0 — success (JSON written to --out, same JSON printed to stdout without secrets)
 *   2 — usage / config / connection error (message on stderr)
 *   3 — could not complete after connecting (query or write failed; message on stderr)
 */

import { statSync } from 'node:fs';
import { dirname } from 'node:path';
import { Pool } from 'pg';
import { CLI_POOL_OPTIONS, withClient } from '../db/pool';
import { pinnedConnection } from '../db/session';
import { ringProblem } from '../audit/keyRegistry';
import { exportChainHead } from '../audit/export';
import type { KeyRing } from '../config';

function parseArgs(argv: string[]): { out: string } | null {
  const args = argv.slice(2);
  let out: string | null = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' && i + 1 < args.length) {
      out = args[++i] ?? null;
    } else {
      return null;
    }
  }
  if (!out) return null;
  return { out };
}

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

export interface RunExportOpts {
  databaseUrl: string;
  auditHmacKeys: KeyRing<string>;
  outPath: string;
}

export interface RunExportResult {
  exitCode: 0 | 2 | 3;
  /** JSON string for stdout (exitCode 0) or error message for stderr (exitCode 2/3). */
  output: string;
}

export async function runExport(opts: RunExportOpts): Promise<RunExportResult> {
  // Check destination directory before connecting to DB (usage/config error → exit 2).
  const dir = dirname(opts.outPath);
  let dirOk: boolean;
  try {
    dirOk = statSync(dir).isDirectory();
  } catch {
    dirOk = false;
  }
  if (!dirOk) {
    return { exitCode: 2, output: `Destination directory does not exist: ${dir}` };
  }

  const pool = new Pool({ ...pinnedConnection(opts.databaseUrl), max: 1, ...CLI_POOL_OPTIONS });
  // A connection that dies while idle in the pool must not crash the CLI.
  pool.on('error', () => { /* ignore */ });

  // Test connectivity first to distinguish config/connect failures (exit 2)
  // from runtime failures during the export operation (exit 3).
  try {
    await withClient(pool, async () => undefined);
  } catch (err) {
    await pool.end().catch(() => { /* ignore */ });
    return { exitCode: 2, output: `Connection failed: ${(err as Error).message}` };
  }

  // A ring with a wrong value for a registered id would sign a head nothing can verify (migration 031).
  try {
    const problem = await ringProblem(pool, opts.auditHmacKeys);
    if (problem !== null) {
      await pool.end().catch(() => { /* ignore */ });
      return { exitCode: 2, output: problem };
    }
  } catch (err) {
    await pool.end().catch(() => { /* ignore */ });
    return { exitCode: 3, output: `Error: ${(err as Error).message}` };
  }

  try {
    const exported = await exportChainHead(pool, opts.auditHmacKeys, opts.outPath);
    // Print the export object without the signature (it's a secret MAC value derived from the key).
    // The file on disk has the full object including signature for verification.
    const { signature: _sig, ...publicFields } = exported;
    return {
      exitCode: 0,
      output: JSON.stringify({ ...publicFields, signature: '[written to file]' }, null, 2),
    };
  } catch (err) {
    return { exitCode: 3, output: `Error: ${(err as Error).message}` };
  } finally {
    await pool.end().catch(() => { /* ignore */ });
  }
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv);
  if (!opts) {
    process.stderr.write('Usage: export-head --out <file>\n');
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

  const result = await runExport({
    databaseUrl: dbUrl,
    auditHmacKeys: keyRingResult,
    outPath: opts.out,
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
