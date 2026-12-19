/**
 * Integration tests for scripts/audit-anchor.sh
 *
 * Tests:
 *   export then verify → 0
 *   tampered head file → 1
 *   missing DATABASE_URL_VERIFIER → 2
 *   unreachable DB (verify) → 2
 *   export-head: AUDIT_HMAC_KEYS unset → 2
 *   export-head: unreachable DB → 2
 *   export-head: missing dest dir → 2
 */
import { Pool } from 'pg';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';

const DB_URL = process.env['DATABASE_URL'] ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';

const AUDIT_KEY    = 'anchor-integration-audit-key-32ch';
const SCRIPT       = join(__dirname, '../../../scripts/audit-anchor.sh');
const GATEWAY_DIR  = join(__dirname, '..');
const DIST_CLI_EXP = join(GATEWAY_DIR, 'dist/cli/export-head.js');
const DIST_CLI_VER = join(GATEWAY_DIR, 'dist/cli/verify-chain.js');

let verifierDbUrl: string;

beforeAll(async () => {
  const pool = new Pool({ connectionString: DB_URL });
  try {
    await resetAndMigrate(pool);

    // Create a login role for the verifier CLI.
    await pool.query(`
      DO $$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anchor_test_verifier') THEN
          CREATE ROLE anchor_test_verifier LOGIN PASSWORD 'anchor_test_pw'
            IN ROLE agentgate_verifier;
        END IF;
      END $$
    `);
  } finally {
    await pool.end();
  }

  verifierDbUrl = DB_URL.replace(/^postgres:\/\/[^@]+@/, 'postgres://anchor_test_verifier:anchor_test_pw@');

  // Build CLI binaries if not already present.
  if (!existsSync(DIST_CLI_EXP) || !existsSync(DIST_CLI_VER)) {
    spawnSync('npm', ['run', 'build'], {
      cwd: GATEWAY_DIR,
      stdio: 'inherit',
    });
  }
  // Fail the whole suite loudly if the CLI still doesn't exist after the build attempt.
  // A silent return inside each test body is a false positive — Jest reports 0
  // assertions as PASS, so a missing build silently produces a green suite.
  if (!existsSync(DIST_CLI_EXP) || !existsSync(DIST_CLI_VER)) {
    throw new Error(
      'dist/cli/export-head.js or dist/cli/verify-chain.js not found — ' +
      'run npm run build before running integration tests',
    );
  }
}, 60_000);

function runScript(args: string[], envOverrides: Record<string, string | undefined> = {}) {
  const env: Record<string, string> = {
    ...process.env as Record<string, string>,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_KEY}`,
    AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    GATEWAY_DIR,
    DATABASE_URL_VERIFIER: verifierDbUrl,
    ...envOverrides,
  };
  // Remove keys explicitly set to undefined
  for (const k of Object.keys(envOverrides)) {
    if (envOverrides[k] === undefined) delete env[k];
  }
  return spawnSync('bash', [SCRIPT, ...args], {
    env,
    encoding: 'utf8',
    timeout: 30_000,
  });
}

describe('audit-anchor.sh', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = join(tmpdir(), `anchor-test-${randomUUID()}`);
    mkdirSync(tmpDir, { recursive: true });
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('export-head then verify exits 0 on a clean chain', () => {
    const exportResult = runScript(['export-head', tmpDir]);
    expect(exportResult.status).toBe(0);

    const files = require('node:fs').readdirSync(tmpDir).filter((f: string) => f.endsWith('.json'));
    expect(files.length).toBe(1);
    const headFile = join(tmpDir, files[0] as string);

    const verifyResult = runScript(['verify', headFile]);
    expect(verifyResult.status).toBe(0);
  });

  it('verify exits 1 when the head file is tampered', () => {
    const exportResult = runScript(['export-head', tmpDir]);
    expect(exportResult.status).toBe(0);

    const files = require('node:fs').readdirSync(tmpDir).filter((f: string) => f.endsWith('.json'));
    const headFile = join(tmpDir, files[0] as string);

    // Tamper: flip a character in the event_hash
    const content = JSON.parse(readFileSync(headFile, 'utf8')) as Record<string, unknown>;
    const originalHash = content['event_hash'] as string;
    content['event_hash'] = originalHash.replace(/^./, c => (c === 'a' ? 'b' : 'a'));
    writeFileSync(headFile, JSON.stringify(content));

    const verifyResult = runScript(['verify', headFile]);
    expect(verifyResult.status).toBe(1);
  });

  it('exits 2 when DATABASE_URL_VERIFIER is not set', () => {
    const result = runScript(['export-head', tmpDir], { DATABASE_URL_VERIFIER: undefined });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('DATABASE_URL_VERIFIER');
  });

  it('verify exits 2 when DATABASE_URL_VERIFIER points to an unreachable DB', () => {
    // First do a valid export so we have a head file to verify against.
    const exportResult = runScript(['export-head', tmpDir]);
    expect(exportResult.status).toBe(0);

    const files = require('node:fs').readdirSync(tmpDir).filter((f: string) => f.endsWith('.json'));
    const headFile = join(tmpDir, files[0] as string);

    // Verify with an unreachable DB: verify-chain exits 2 (connect failure);
    // the script passes exit 2 through unchanged.
    const result = runScript(['verify', headFile], {
      DATABASE_URL_VERIFIER: 'postgres://nobody:nobody@127.0.0.1:19999/nonexistent',
    });
    expect(result.status).toBe(2);
  });

  it('export-head exits 2 when AUDIT_HMAC_KEYS is not set', () => {
    const result = runScript(['export-head', tmpDir], {
      AUDIT_HMAC_KEYS: undefined,
      AUDIT_HMAC_ACTIVE_KEY_ID: undefined,
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('AUDIT_HMAC_KEYS');
  });

  it('export-head exits 2 when DATABASE_URL_VERIFIER points to an unreachable DB', () => {
    const result = runScript(['export-head', tmpDir], {
      DATABASE_URL_VERIFIER: 'postgres://nobody:nobody@127.0.0.1:19999/nonexistent',
    });
    expect(result.status).toBe(2);
  });

  it('export-head exits 2 when destination directory does not exist', () => {
    const result = runScript(['export-head', join(tmpDir, 'nonexistent-subdir')]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('nonexistent-subdir');
  });
});
