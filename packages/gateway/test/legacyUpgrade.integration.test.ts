/**
 * Upgrading a database whose runs were written by REAL older gateways
 * (test/fixtures/legacy/*.sql: the commit before migration 026 and the one
 * before 028, driven over HTTP with their own executor and sweeper; see
 * scripts/generate-legacy-fixtures.sh): after every later migration, every
 * legacy run is genuine, recover-runs removes none of them (only the junk the
 * login adds afterwards, in every state), and the current gateway starts and
 * lists them as verified.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Pool } from 'pg';
import { testDatabaseUrl } from './helpers/testDb';
import { restoreLegacy, upgradeLegacy, type LegacyEra } from './helpers/legacyFixture';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { startGateway } from './helpers/gatewayProcess';
import { recoverRuns } from '../src/cli/recover-runs';
import { registerAuditKeys } from '../src/cli/register-audit-keys';
import { makeKeyRing } from '../src/config';
import { LEGACY } from './legacy/legacyKeys';

jest.setTimeout(180_000);

const DB_URL = testDatabaseUrl();
const keys = makeKeyRing(LEGACY.auditKey, LEGACY.auditKeyId);
let admin: Pool;
let tmp = '';

beforeAll(() => {
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  tmp = mkdtempSync(join(tmpdir(), 'pactra-legacy-up-'));
});
afterAll(async () => {
  await admin.end();
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

async function legacyRuns(): Promise<Map<string, string>> {
  const { rows } = await admin.query<{ id: string; current_state: string }>('SELECT id, current_state FROM action_runs');
  return new Map(rows.map(r => [r.id, r.current_state]));
}

describe.each(['pre026', 'pre028'] as LegacyEra[])('%s', era => {
  let legacy: Map<string, string>;

  beforeAll(async () => {
    await restoreLegacy(admin, era);
    legacy = await legacyRuns();
    await upgradeLegacy(admin, era);
    // register-audit-keys, as the upgrade does: it sets the check value once the earliest legacy event under the id verifies.
    expect(await registerAuditKeys(admin, keys)).toMatchObject({ checkValuesSet: [LEGACY.auditKeyId], overridden: [] });
  });

  it('the fixture holds real runs in every finished state and one pending', () => {
    const states = [...legacy.values()];
    for (const s of ['executed', 'failed', 'rejected', 'expired', 'blocked', 'pending_approval']) expect(states).toContain(s);
    expect(legacy.size).toBe(15);
  });

  it('recover-runs classes every legacy run as genuine (dry run)', async () => {
    const r = await recoverRuns(admin, keys, { apply: false });
    expect(r).toMatchObject({ examined: 15, genuine: 15, junk: 0 });
  });

  it('with junk added in every state afterwards, --apply removes only the junk: every legacy run stays', async () => {
    await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${LEGACY.appPassword}'`);
    const u = new URL(DB_URL);
    const app = new Pool({ connectionString: `postgres://agentgate_app:${LEGACY.appPassword}@${u.host}${u.pathname}`, max: 2 });
    let added = 0;
    try {
      for (const state of ['pending_approval', 'approved', 'executing', 'rejected', 'executed', 'blocked'] as const) {
        const runs = await junkRuns(app, 20, { state, retention: 'none' });
        await junkEvents(app, runs.map(r => junkProposal(r, { keyId: LEGACY.auditKeyId })));
        added += runs.length;
      }
    } finally {
      await app.end();
    }
    const dry = await recoverRuns(admin, keys, { apply: false });
    // Junk under the legacy key id itself, with HMACs that don't verify: not an unknown key, but the
    // safety net counts it (it could be a wrong key value or an environment problem), so --apply needs
    // --allow-failed-verification.
    expect(dry).toMatchObject({ genuine: 15, junk: added, junkUnderUnknownKey: 0, junkFailedVerification: added });
    expect(dry.warnings).toHaveLength(1);
    await expect(recoverRuns(admin, keys, { apply: true, expectJunk: dry.junkFingerprint })).rejects.toThrow(/--allow-failed-verification/);
    const r = await recoverRuns(admin, keys, { apply: true, expectJunk: dry.junkFingerprint, allowFailedVerification: true });
    expect(r).toMatchObject({ applied: true, genuine: 15, junk: added });
    expect(await legacyRuns()).toEqual(legacy);
  });

  it('the current gateway starts on the upgraded database and lists the finished legacy runs as verified', async () => {
    const catalog = JSON.parse(readFileSync(join(__dirname, '..', 'config', 'tools.json'), 'utf8')) as { tools: Array<Record<string, unknown>> };
    const catalogPath = join(tmp, `${era}-tools.json`);
    writeFileSync(catalogPath, JSON.stringify(catalog));
    const u = new URL(DB_URL);
    const gw = await startGateway(`legacy-up-${era}`, {
      DATABASE_URL: `postgres://agentgate_app:${LEGACY.appPassword}@${u.host}${u.pathname}`,
      LOG_LEVEL: 'warn', CATALOG_PATH: catalogPath,
      AGENT_ID: LEGACY.agentId, AGENT_TOKEN: LEGACY.agentToken, APPROVER_ID: LEGACY.approverId, APPROVER_TOKEN: LEGACY.approverToken,
      AUDIT_HMAC_KEYS: `${LEGACY.auditKeyId}:${LEGACY.auditKey}`, AUDIT_HMAC_ACTIVE_KEY_ID: LEGACY.auditKeyId,
      PAYLOAD_KEYS: `k1:${LEGACY.payloadKeyHex}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: LEGACY.redactionKey,
      EXECUTOR_ENABLED: 'false',
    });
    try {
      // The pending legacy run is past its TTL, so the gateway's sweeper expires it a few seconds
      // after start. Wait for that: the list is then the 14 finished legacy runs and this one, always.
      const pending = [...legacy].filter(([, state]) => state === 'pending_approval').map(([id]) => id);
      expect(pending).toHaveLength(1);
      for (const end = Date.now() + 60_000; (await legacyRuns()).get(pending[0]!) !== 'expired';) {
        if (Date.now() > end) throw new Error('the sweeper did not expire the pending legacy run');
        await new Promise(r => setTimeout(r, 100));
      }
      const res = await fetch(`${gw.base}/runs?state=executed,failed,rejected,expired,blocked&limit=50`, {
        headers: { Authorization: `Bearer ${LEGACY.approverToken}` },
      });
      expect(res.status).toBe(200);
      const body = await res.json() as { runs: Array<{ id: string; verified: boolean }>; unverified_hidden: number };
      const listed = body.runs.map(r => r.id);
      expect(listed.filter(id => id !== pending[0])).toHaveLength(14);
      expect([...listed].sort()).toEqual([...legacy.keys()].sort());
      expect(body.runs.every(r => r.verified)).toBe(true);
      expect(body.unverified_hidden).toBe(0);
    } finally {
      await gw.stop();
    }
  });
});
