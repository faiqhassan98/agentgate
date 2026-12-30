/**
 * Generates a legacy database fixture with a REAL older gateway build (not run
 * by the normal suites: run it with scripts/generate-legacy-fixtures.sh).
 *
 * The database is migrated only up to LEGACY_UPTO ('025' = before migration 026,
 * '027' = before 028), and the old gateway (PACTRA_SERVER_JS, built from the
 * commit named in the script) writes every run itself over HTTP, with its own
 * executor and sweeper: executed and failed reads and writes, rejected,
 * expired, blocked (escalation cap and resource allowlist), and pending runs
 * left in a working state. The script then dumps the public schema to
 * test/fixtures/legacy/<era>.sql, which legacyUpgrade.integration.test.ts
 * restores and upgrades with the current migrations.
 *
 * All keys and tokens here are fixed throwaway test values (LEGACY in
 * test/legacy/legacyKeys.ts), not secrets.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { resetAndMigrate } from '../helpers/migrate';
import { testDatabaseUrl } from '../helpers/testDb';
import { startGateway, waitFor, type GatewayProcess } from '../helpers/gatewayProcess';
import { LEGACY } from './legacyKeys';

const DB_URL = testDatabaseUrl();
const UPTO = process.env['LEGACY_UPTO'] ?? '';
const OLD_ROOT = process.env['LEGACY_OLD_ROOT'] ?? '';
let admin: Pool;
let gw: GatewayProcess;
let tmp = '';

async function call(method: string, path: string, token: string, body?: object): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(gw.base + path, {
    method, headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json: Record<string, unknown> = {};
  try { json = await res.json() as Record<string, unknown>; } catch { /* not JSON */ }
  return { status: res.status, json };
}

const pr = (repo: string) => ({ owner: 'octo', repo, title: `legacy ${randomUUID()}`, body: 'b', head: 'feature', base: 'main' });
const propose = (tool: string, payload: object) =>
  call('POST', '/actions', LEGACY.agentToken, { idempotency_key: randomUUID(), tool_name: tool, payload });

async function stateOf(cid: string): Promise<string | undefined> {
  const { rows } = await admin.query<{ current_state: string }>('SELECT current_state FROM action_runs WHERE correlation_id = $1', [cid]);
  return rows[0]?.current_state;
}

async function decide(cid: string, how: 'approve' | 'reject'): Promise<void> {
  const d = await call('GET', `/approval/${cid}/detail`, LEGACY.approverToken);
  expect(d.status).toBe(200);
  const r = how === 'approve'
    ? await call('POST', `/approval/${cid}/approve`, LEGACY.approverToken, { binding_hash: d.json['binding_hash'] })
    : await call('POST', `/approval/${cid}/reject`, LEGACY.approverToken, { rejection_note: 'legacy fixture' });
  expect(r.status).toBe(200);
}

beforeAll(async () => {
  if (!/^0\d\d$/.test(UPTO) || !OLD_ROOT) throw new Error('set LEGACY_UPTO and LEGACY_OLD_ROOT (use scripts/generate-legacy-fixtures.sh)');
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin, { upTo: UPTO });
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${LEGACY.appPassword}'`);
  tmp = mkdtempSync(join(tmpdir(), 'pactra-legacy-'));
  const catalog = JSON.parse(readFileSync(join(OLD_ROOT, 'packages/gateway/config/tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok', 'octo/bad'];
  const catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));
  const u = new URL(DB_URL);
  gw = await startGateway(`legacy-${UPTO}`, {
    DATABASE_URL: `postgres://agentgate_app:${LEGACY.appPassword}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'warn', CATALOG_PATH: catalogPath,
    AGENT_ID: LEGACY.agentId, AGENT_TOKEN: LEGACY.agentToken, APPROVER_ID: LEGACY.approverId, APPROVER_TOKEN: LEGACY.approverToken,
    AUDIT_HMAC_KEYS: `${LEGACY.auditKeyId}:${LEGACY.auditKey}`, AUDIT_HMAC_ACTIVE_KEY_ID: LEGACY.auditKeyId,
    PAYLOAD_KEYS: `k1:${LEGACY.payloadKeyHex}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: LEGACY.redactionKey,
    RECEIPT_SIGNING_KEYS: `rk1:${LEGACY.receiptPrivB64url}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'rk1',
    EXECUTOR_ENABLED: 'true', GITHUB_TOKEN: 'ghp_legacy_fixture_not_a_token', EXECUTOR_POLL_MS: '500',
    EXPIRY_SWEEP_INTERVAL_MS: '1000', TTL_DEFAULT_SECONDS: '6',
  });
}, 120_000);

afterAll(async () => {
  await gw?.stop();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

it('the old gateway writes runs in every finished state, and leaves some pending', async () => {
  const want: Record<string, string[]> = { executed: [], failed: [], rejected: [], expired: [], blocked: [] };

  // Reads: executed (octo/ok) and failed (octo/bad: the stub answers 422).
  for (const repo of ['ok', 'ok', 'bad']) {
    const r = await propose('get_issue', { owner: 'octo', repo, number: 1 });
    expect([200, 202]).toContain(r.status);
    want[repo === 'ok' ? 'executed' : 'failed']!.push(r.json['correlation_id'] as string);
  }
  // Writes (each escalates; the escalation cap is 10 per 5 minutes): 3 executed, 2 failed, 2 rejected, 2 expired.
  const plan: Array<[string, 'approve' | 'reject' | 'wait']> = [
    ['ok', 'approve'], ['ok', 'approve'], ['ok', 'approve'], ['bad', 'approve'], ['bad', 'approve'],
    ['ok', 'reject'], ['ok', 'reject'], ['ok', 'wait'], ['ok', 'wait'],
  ];
  for (const [repo, how] of plan) {
    const r = await propose('create_pull_request', pr(repo));
    expect(r.status).toBe(202);
    const cid = r.json['correlation_id'] as string;
    if (how === 'wait') { want['expired']!.push(cid); continue; }
    await decide(cid, how);
    want[how === 'reject' ? 'rejected' : repo === 'ok' ? 'executed' : 'failed']!.push(cid);
  }
  // Blocked: a repository outside the allowlist.
  const blockedAllow = await propose('create_pull_request', { ...pr('ok'), owner: 'evil' });
  want['blocked']!.push(blockedAllow.json['correlation_id'] as string);

  await waitFor('every run to finish', async () => {
    for (const [state, cids] of Object.entries(want)) {
      for (const cid of cids) if ((await stateOf(cid)) !== state) return false;
    }
    return true;
  }, 60_000, 250);

  // The 10th escalation in 5 minutes, then the 11th: blocked by the escalation cap.
  const tenth = await propose('create_pull_request', pr('ok'));
  expect(tenth.status).toBe(202);
  const pendingCid = tenth.json['correlation_id'] as string;
  const capped = await propose('create_pull_request', pr('ok'));
  want['blocked']!.push(capped.json['correlation_id'] as string);
  expect(await stateOf(capped.json['correlation_id'] as string)).toBe('blocked');
  // Stop before the sweeper expires the last one: it stays pending_approval (a genuine working-state run).
  await gw.stop();
  expect(await stateOf(pendingCid)).toBe('pending_approval');

  const { rows } = await admin.query<{ current_state: string; n: string }>(
    'SELECT current_state, count(*) AS n FROM action_runs GROUP BY 1 ORDER BY 1');
  console.log('LEGACY_FIXTURE', UPTO, JSON.stringify(Object.fromEntries(rows.map(r => [r.current_state, Number(r.n)]))));
}, 180_000);
