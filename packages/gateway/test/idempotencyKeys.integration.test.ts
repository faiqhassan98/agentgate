/**
 * Black-box: idempotency must not depend on any key staying unchanged, and the
 * audit key ids the gateway trusts are registered by the database owner only
 * (migration 029).
 *
 * Threat model as in keySquatAttacks: the attacker has the gateway's own
 * database login (agentgate_app) and no key or token. 1ddc867 found an
 * agent's earlier run under (actor, idempotency key, idem_tag), with the tag
 * keyed by REDACTION_HMAC_KEY: a gateway started with another redaction key
 * created a second run for the same key. Each case says what 1ddc867 did.
 */
import { randomUUID } from 'node:crypto';
import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { startGateway, type GatewayProcess } from './helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '../src/config';
import { createIdentity, insertRawEvent } from './helpers/receiptSeed';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'idem-app-pw-not-a-secret';
const AUDIT_K1 = 'idem-audit-key-k1-that-is-32-chars!!';
const AUDIT_K2 = 'idem-audit-key-k2-that-is-32-chars!!';
const PEPPER = 'idem-token-pepper-that-is-32-chars!!';
const REDACTION_1 = 'idem-redaction-key-one-32-chars-min!';
const REDACTION_2 = 'idem-redaction-key-two-32-chars-min!';
const PAYLOAD = `k1:${'8'.repeat(64)}`;
const AGENT_TOKEN = 'idem-agent-token-not-a-secret-32ch!';
const AGENT = 'idem-agent';

let admin: Pool;
let app: Pool;
let tmp = '';
let catalogPath = '';
const gateways: GatewayProcess[] = [];

const tokenHash = (t: string) => createHmac('sha256', PEPPER).update(t).digest();

function envFor(over: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const u = new URL(DB_URL);
  return {
    DATABASE_URL: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`,
    LOG_LEVEL: 'info', CATALOG_PATH: catalogPath,
    IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_K1}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION_1,
    EXECUTOR_ENABLED: 'false', GITHUB_TOKEN: 'ghp_idem_test_token_not_real',
    ...over,
  };
}

async function start(name: string, over: NodeJS.ProcessEnv = {}): Promise<GatewayProcess> {
  const g = await startGateway(name, envFor(over));
  gateways.push(g);
  return g;
}

function configFor(): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, IDENTITY_TABLE_MODE: 'db', TOKEN_HMAC_PEPPER: PEPPER,
    AUDIT_HMAC_KEYS: `k1:${AUDIT_K1}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: PAYLOAD, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: REDACTION_1, EXECUTOR_ENABLED: 'false',
  });
  for (const k of ['AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN']) delete process.env[k];
  try { return loadConfig(); } finally { process.env = saved; }
}

const prPayload = (title: string) => ({ owner: 'octo', repo: 'ok', title, body: 'b', head: 'feature', base: 'main' });

async function propose(g: GatewayProcess, key: string): Promise<{ status: number; id: string | undefined }> {
  const res = await fetch(`${g.base}/actions`, {
    method: 'POST', headers: { Authorization: `Bearer ${AGENT_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ idempotency_key: key, tool_name: 'create_pull_request', payload: prPayload(key) }),
  });
  const json = await res.json().catch(() => ({})) as Record<string, unknown>;
  return { status: res.status, id: json['correlation_id'] as string | undefined };
}

/** Runs the gateway recorded under the key: rows with a proposed event the test can't forge (any tag). */
async function runsUnder(key: string): Promise<number> {
  const { rows } = await admin.query<{ n: string }>(
    `SELECT count(*) AS n FROM action_runs r WHERE r.actor_id = $1 AND r.idempotency_key = $2
        AND EXISTS (SELECT 1 FROM audit_events e WHERE e.action_run_id = r.id AND e.event_type = 'proposed' AND e.hmac_key_id IN ('k1', 'k2')
                      AND e.event_hash <> repeat('f', 64))`, [AGENT, key]);
  return Number(rows[0]!.n);
}

/** Junk 'proposed' events for (AGENT, key), as the login can append them (no key: invalid HMAC or an unregistered key id). */
async function junkProposals(key: string, n: number): Promise<void> {
  for (let i = 0; i < n; i++) {
    await insertRawEvent(app, {
      runId: randomUUID(), type: 'proposed', actor: AGENT, tool: 'create_pull_request', payloadHash: 'a'.repeat(64),
      metadata: { idempotency_key: key, correlation_id: randomUUID(), ttl_expires_at: new Date(Date.now() + 3600_000).toISOString(), quorum_threshold: 1 },
      keyId: i % 2 === 0 ? 'k1' : 'k-never-registered', createdAt: new Date(),
    });
  }
}

let g1: GatewayProcess;
let g2: GatewayProcess;

beforeAll(async () => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });

  tmp = mkdtempSync(join(tmpdir(), 'pactra-idem-'));
  const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
  for (const t of catalog.tools) t['resourceAllowlist'] = ['octo/ok'];
  catalogPath = join(tmp, 'tools.json');
  writeFileSync(catalogPath, JSON.stringify(catalog));

  await createIdentity(admin, configFor(), AGENT, 'agent', tokenHash(AGENT_TOKEN));
  g1 = await start('ID-1');
  g2 = await start('ID-2', { REDACTION_HMAC_KEY: REDACTION_2 });
});

afterAll(async () => {
  for (const g of gateways) await g.stop('SIGKILL');
  await app?.end();
  await admin?.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

describe('idempotency without depending on a key', () => {
  it('REDACTION_HMAC_KEY changed: the repeat finds the same run', async () => {
    const key = `idem-${randomUUID()}`;
    const first = await propose(g1, key);
    expect(first.status).toBe(202);
    const again = await propose(g2, key);
    expect(again).toEqual({ status: 200, id: first.id }); // 1ddc867: 202 and a second run
    expect(await runsUnder(key)).toBe(1);
  });

  it('audit key rotated (the old key stays in the ring): the repeat finds the same run', async () => {
    const key = `idem-${randomUUID()}`;
    const first = await propose(g1, key);
    expect(first.status).toBe(202);
    const rotated = await start('ID-ROT', { AUDIT_HMAC_KEYS: `k1:${AUDIT_K1},k2:${AUDIT_K2}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k2', REDACTION_HMAC_KEY: REDACTION_2 });
    expect(await propose(rotated, key)).toEqual({ status: 200, id: first.id });
    // And back: a run proposed under k2 is found by an instance with k2 in its ring and k1 active
    // (the first step of a rotation, docs/operations.md).
    const key2 = `idem-${randomUUID()}`;
    const second = await propose(rotated, key2);
    expect(second.status).toBe(202);
    const both = await start('ID-BOTH', { AUDIT_HMAC_KEYS: `k1:${AUDIT_K1},k2:${AUDIT_K2}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k1' });
    expect(await propose(both, key2)).toEqual({ status: 200, id: second.id });
    // g1 was started before k2 was registered and lacks it: it can't prove the run, and it
    // must not create a second one either (refused: AUDIT_PROOF_FAILED).
    const stale = await propose(g1, key2);
    expect(stale.status).toBe(409);
    expect(await runsUnder(key2)).toBe(1);
    await rotated.stop('SIGTERM');
    await both.stop('SIGTERM');
  });

  it('rolling restart: two instances with different redaction keys, 20 requests at once, one run', async () => {
    for (let round = 0; round < 3; round++) {
      const key = `idem-${randomUUID()}`;
      // Each instance lets only a few requests per agent run at once (429, Retry-After): retried
      // as an agent would, so the requests on the two instances still overlap.
      const results = await Promise.all(Array.from({ length: 20 }, async (_, i) => {
        for (;;) {
          const r = await propose(i % 2 === 0 ? g1 : g2, key);
          if (r.status !== 429) return r;
          await new Promise(res => setTimeout(res, 50 + Math.random() * 100));
        }
      }));
      expect(results.filter(r => r.status === 202)).toHaveLength(1); // 1ddc867: one per redaction key
      expect(results.filter(r => r.status !== 202 && r.status !== 200)).toEqual([]);
      expect(new Set(results.map(r => r.id)).size).toBe(1);
      expect(await runsUnder(key)).toBe(1);
    }
  });

  it('junk rows and junk proposed events on the key, before and after, don\'t take it or hide the run', async () => {
    const key = `idem-${randomUUID()}`;
    for (const tag of [null, 'b'.repeat(64)]) {
      await app.query(
        `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at, idem_tag)
         VALUES ($1, $2, 'create_pull_request', 'write', $3, $4, 'proposed', 2, clock_timestamp() + interval '1 hour', $5)`,
        [key, randomUUID(), AGENT, 'c'.repeat(64), tag]);
    }
    await junkProposals(key, 300);
    const first = await propose(g1, key);
    expect(first.status).toBe(202);
    await junkProposals(key, 300);
    expect(await propose(g2, key)).toEqual({ status: 200, id: first.id });
    expect(await propose(g1, key)).toEqual({ status: 200, id: first.id });
    expect(await runsUnder(key)).toBe(1);
  });
});

describe('audit key id registry (owner-only)', () => {
  it('the app login can\'t add, change or remove a registered key id', async () => {
    for (const sql of [
      `INSERT INTO audit_key_registry (key_id) VALUES ('k-attacker')`,
      `UPDATE audit_key_registry SET key_id = 'k-attacker' WHERE key_id = 'k1'`,
      `DELETE FROM audit_key_registry WHERE key_id = 'k1'`,
    ]) {
      await expect(app.query(sql)).rejects.toThrow(/permission denied/);
    }
    const { rows } = await app.query<{ key_id: string }>('SELECT key_id FROM audit_key_registry ORDER BY key_id');
    expect(rows.map(r => r.key_id)).toEqual(['k1', 'k2']);
  });

  it('a gateway whose ring lacks a registered key id refuses to start (a key removed by mistake)', async () => {
    // k2 is registered (the rotation above); this instance only has k1.
    await expect(start('ID-NOK2', { PACTRA_TEST_NO_REGISTER: '1' })).rejects.toThrow(/registered.*k2|k2.*registered/);
  });

  it('a gateway whose active key id is not registered refuses to start', async () => {
    await expect(start('ID-NOREG', {
      PACTRA_TEST_NO_REGISTER: '1',
      AUDIT_HMAC_KEYS: `k1:${AUDIT_K1},k2:${AUDIT_K2},k3:${'idem-audit-key-k3-that-is-32-chars!!'}`, AUDIT_HMAC_ACTIVE_KEY_ID: 'k3',
    })).rejects.toThrow(/not registered/);
  });
});
