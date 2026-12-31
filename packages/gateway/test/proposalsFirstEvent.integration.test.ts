/**
 * checkProposals (src/audit/proposals.ts) loads one event per run: the run's
 * first 'proposed' event. The login can read genuine run ids and append any
 * number of junk 'proposed' events naming them; fad9bdf loaded and HMAC-checked
 * every one on every check (and walk), so the cost grew with the junk.
 */
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { junkEvents, junkProposal, junkRuns } from './helpers/junk';
import { loadConfig, type GatewayConfig } from '../src/config';
import { checkProposals, ProposalVerdicts } from '../src/audit/proposals';
import type { Queryable } from '../src/audit/proof';

const DB_URL = testDatabaseUrl();
const APP_PW = 'first-event-app-pw-not-a-secret';
let admin: Pool;
let app: Pool;
let config: GatewayConfig;

beforeAll(async () => {
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: 'fe-agent', AGENT_TOKEN: 'fe-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'fe-approver', APPROVER_TOKEN: 'fe-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: 'k1:fe-audit-key-that-is-32-chars!!!', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'f'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: 'fe-redaction-key-that-32-chars!!',
    EXECUTOR_ENABLED: 'false',
  });
  config = loadConfig();
  admin = new Pool({ connectionString: DB_URL, max: 4 });
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 4 });
}, 60_000);
afterAll(async () => { await app.end(); await admin.end(); });

/**
 * A Queryable that counts what is returned to the gateway: full event rows (they carry
 * event_type), and locations (seq_no and byte_size only: the bounded read locates first).
 */
function counting(db: Pool): { db: Queryable; rows: () => number; located: () => number } {
  let n = 0;
  let located = 0;
  return {
    db: { query: async (text: string, params?: unknown[]) => {
      const r = await db.query(text, params);
      for (const row of r.rows as Array<Record<string, unknown>>) {
        if ('event_type' in row) n++;
        else if ('byte_size' in row && 'seq_no' in row) located++;
      }
      return r;
    } } as Queryable,
    rows: () => n,
    located: () => located,
  };
}

it('10,000 junk proposed events naming a genuine run: still genuine, and one event is loaded (fad9bdf: 10,001)', async () => {
  const run = await seedRun(admin, config, { state: 'pending_approval', toolName: 'test_write', actionClass: 'write', riskTier: 2, payload: {}, actorId: 'fe-agent' });
  const ref = { id: run.id, correlation_id: run.correlationId };
  await junkEvents(app, Array.from({ length: 10_000 }, () => junkProposal({ id: run.id, correlationId: run.correlationId })));
  const q = counting(admin);
  const t0 = performance.now();
  const { verdict } = await checkProposals(q.db, config.auditHmacKeys, [ref], { site: 'test', verdicts: new ProposalVerdicts() });
  const ms = performance.now() - t0;
  expect(verdict.get(run.id)).toBe(true);
  expect(q.rows()).toBe(1);
  expect(q.located()).toBe(1);
  expect(ms).toBeLessThan(200);
}, 60_000);

it('a junk run stays junk: its first proposed event is junk, whatever follows', async () => {
  const [j] = await junkRuns(app, 1, { state: 'pending_approval' });
  await junkEvents(app, [junkProposal(j!), junkProposal(j!, { keyId: 'k-made-up' })]);
  const none = await junkRuns(app, 1, { state: 'pending_approval' });
  const { verdict } = await checkProposals(admin, config.auditHmacKeys,
    [{ id: j!.id, correlation_id: j!.correlationId }, { id: none[0]!.id, correlation_id: none[0]!.correlationId }],
    { site: 'test', verdicts: new ProposalVerdicts() });
  expect(verdict.get(j!.id)).toBe(false);
  expect(verdict.get(none[0]!.id)).toBe(false);
});
