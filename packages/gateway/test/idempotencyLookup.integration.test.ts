/**
 * The idempotency lookup goes by run row, not by event (findProposedRun,
 * docs/design/junk-and-e2.md item 2).
 *
 * Threat model: the attacker has the gateway's database login and no keys. At
 * 930e1b3 the lookup walked every 'proposed' event under (actor, key). Events
 * can't be deleted, so what the attacker appended stayed after the login was
 * rotated: 300k junk events made every request under the key take seconds, and
 * one naming a retired audit key id made it fail (409) for good.
 *
 * "Same answers as the event walk" compares with that version, kept unchanged in
 * helpers/eventWalkLookup.ts.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import * as fc from 'fast-check';
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { testDatabaseUrl } from './helpers/testDb';
import { seedRun } from './helpers/seedRuns';
import { junkEvents, type JunkEvent } from './helpers/junk';
import { findProposedRunByEvents } from './helpers/eventWalkLookup';
import { loadConfig, type GatewayConfig } from '../src/config';
import { loadCatalog } from '../src/tools/catalog';
import { createPolicyEngine } from '../src/policy/engine';
import { createActionService, findProposedRun, type PairVerdicts } from '../src/services/ActionService';
import type { ProposeResult } from '../src/services/types';
import { ProposalVerdicts } from '../src/audit/proposals';
import { keyCheckValue } from '../src/audit/keyRegistry';
import { idempotencyTag } from '../src/audit/tags';
import { recoverRuns } from '../src/cli/recover-runs';

jest.setTimeout(600_000);

const DB_URL = testDatabaseUrl();
const APP_PW = 'lookup-app-pw-not-a-secret';
const K1 = 'lk-k1-audit-key-that-is-32-chars!!';
const K2 = 'lk-k2-audit-key-that-is-32-chars!!';
const RED_1 = 'lk-redaction-key-one-32-chars-min!';
const RED_2 = 'lk-redaction-key-two-32-chars-min!';
const AGENT = 'lookup-agent';
/** Registered and retired: in no gateway's ring, and the login can read it in the registry. */
const RETIRED = 'k0';
const P95_MS = 50;
const ROUNDS = 20;

const admin = new Pool({ connectionString: DB_URL, max: 4 });
let app: Pool;
const { catalog } = loadCatalog(join(__dirname, 'fixtures', 'tools.json'));

function configWith(keys: string, redaction: string): GatewayConfig {
  const saved = { ...process.env };
  Object.assign(process.env, {
    DATABASE_URL: DB_URL, AGENT_ID: AGENT, AGENT_TOKEN: 'lk-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'lk-approver', APPROVER_TOKEN: 'lk-approver-token-that-32-chars!',
    AUDIT_HMAC_KEYS: keys, AUDIT_HMAC_ACTIVE_KEY_ID: keys.includes('k2:') ? 'k2' : 'k1',
    PAYLOAD_KEYS: `k1:${'9'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: redaction,
    EXECUTOR_ENABLED: 'false',
  });
  try { return loadConfig(); } finally { process.env = saved; }
}
const one = configWith(`k1:${K1}`, RED_1);
const oneOtherRedaction = configWith(`k1:${K1}`, RED_2);
const both = configWith(`k1:${K1},k2:${K2}`, RED_1);
const bothOtherRedaction = configWith(`k1:${K1},k2:${K2}`, RED_2);

function openApp(): void {
  const u = new URL(DB_URL);
  app = new Pool({ connectionString: `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`, max: 6 });
}

const forgetful = (): PairVerdicts => ({ genuine: new ProposalVerdicts(), junk: new ProposalVerdicts() });
type Lookup = typeof findProposedRun;
/** What a lookup finds, in a transaction as propose() runs it: a run id, null or 'key_missing'. */
async function look(find: Lookup | typeof findProposedRunByEvents, config: GatewayConfig, actor: string, key: string, known?: PairVerdicts): Promise<string | null> {
  const c = await app.connect();
  try {
    await c.query('BEGIN');
    const r = await (find as Lookup)(c, config, actor, key, known);
    await c.query('COMMIT');
    return r === null || r === 'key_missing' ? r : r.id;
  } catch (err) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally { c.release(); }
}

/** A read, which policy allows at once: an agent may only have a few writes escalated per 10 minutes. */
const propose = (config: GatewayConfig, actorId: string, idempotencyKey: string): Promise<ProposeResult> =>
  createActionService(app, config, createPolicyEngine(config, catalog), catalog)
    .propose({ actorId, idempotencyKey, toolName: 'test_read', payload: {} });
/** The correlation id of a new run. Anything else (a replay, a refusal) fails. */
async function proposeNew(config: GatewayConfig, actor: string, key: string): Promise<string> {
  const r = await propose(config, actor, key);
  if (r.kind !== 'auto') throw new Error(`not a new run: ${JSON.stringify(r)}`);
  return r.correlationId;
}

const rowId = async (correlationId: string): Promise<string> =>
  (await admin.query<{ id: string }>('SELECT id FROM action_runs WHERE correlation_id = $1', [correlationId])).rows[0]!.id;

/** As the owner, past the triggers. */
async function asOwner(sql: string, params: unknown[]): Promise<void> {
  const c = await admin.connect();
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL session_replication_role = replica');
    await c.query(sql, params);
    await c.query('COMMIT');
  } finally { c.release(); }
}
/** What retention leaves of a run: its row is gone, its events stay. */
const purge = (id: string) => asOwner('DELETE FROM action_runs WHERE id = $1', [id]);

const junkProposal = (actor: string, key: string, over: Partial<JunkEvent> = {}): JunkEvent => ({
  runId: randomUUID(), type: 'proposed', actor, tool: 'test_write',
  metadata: { idempotency_key: key, correlation_id: randomUUID(), ttl_expires_at: new Date(Date.now() + 3600_000).toISOString(), quorum_threshold: 1 },
  ...over,
});

/** Junk rows under (actor, key), as the login inserts them: every other one with no tag. Each gets a junk 'proposed' event.
 *  Dated yesterday: the agent's rate limit counts the rows of the last 10 minutes, and that stops by itself. */
async function junkRows(actor: string, key: string, n: number, keyId = 'k1'): Promise<string[]> {
  const c = await app.connect();
  let ids: string[];
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL statement_timeout = 0');
    ids = (await c.query<{ id: string }>(
      `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id, payload_hash, current_state, risk_tier, ttl_expires_at, idem_tag)
       SELECT $1, gen_random_uuid()::text, 'test_write', 'write', $2, repeat('c', 64), 'proposed', 2, clock_timestamp() + interval '1 hour',
              CASE WHEN g % 2 = 0 THEN $3::text || lpad(to_hex(g), 32, '0') END
         FROM generate_series(1, $4::int) g RETURNING id`, [key, actor, randomBytes(16).toString('hex'), n])).rows.map(r => r.id);
    await c.query('COMMIT');
  } finally { c.release(); }
  await junkEvents(app, ids.map(runId => junkProposal(actor, key, { runId, keyId })));
  await asOwner(`UPDATE action_runs SET created_at = created_at - interval '1 day' WHERE id = ANY($1::uuid[])`, [ids]);
  return ids;
}

const at = (ms: number[], q: number): number => [...ms].sort((a, b) => a - b)[Math.ceil(ms.length * q) - 1]!;
const p95 = (ms: number[]): number => at(ms, 0.95);
const shown = (ms: number[]): string => `p50 ${at(ms, 0.5).toFixed(1)} ms, p95 ${p95(ms).toFixed(1)} ms`;
async function timed<T>(ms: number[], f: () => Promise<T>): Promise<T> {
  const t0 = performance.now();
  const r = await f();
  ms.push(performance.now() - t0);
  return r;
}

beforeAll(async () => {
  await resetAndMigrate(admin);
  await admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
  await admin.query('INSERT INTO audit_key_registry (key_id, check_value) VALUES ($1, $2), ($3, $4)',
    ['k1', keyCheckValue(K1, 'k1'), 'k2', keyCheckValue(K2, 'k2')]);
  await admin.query('INSERT INTO audit_key_registry (key_id, retired_at) VALUES ($1, clock_timestamp())', [RETIRED]);
  openApp();
});
afterAll(async () => { await app?.end(); await admin.end(); });

// ── The same answers as the event walk ────────────────────────────────────────

describe('same answers as the event walk (930e1b3)', () => {
  type Step =
    | { do: 'genuine'; config: 'one' | 'oneOtherRedaction' | 'both' }
    | { do: 'seeded' } // a genuine row with no tag: a second one under the pair, as versions before 029 could leave
    | { do: 'purge' }
    | { do: 'junkRow'; keyId: string }
    | { do: 'junkEvent'; keyId: string }
    | { do: 'junkOnGenuine' };
  const configs = { one, oneOtherRedaction, both };
  const keyId = fc.constantFrom('k1', 'k2', 'k-never-registered');
  const step: fc.Arbitrary<Step> = fc.oneof(
    { weight: 3, arbitrary: fc.record({ do: fc.constant('genuine' as const), config: fc.constantFrom('one' as const, 'oneOtherRedaction' as const, 'both' as const) }) },
    { weight: 1, arbitrary: fc.record({ do: fc.constant('seeded' as const) }) },
    { weight: 2, arbitrary: fc.record({ do: fc.constant('purge' as const) }) },
    { weight: 3, arbitrary: fc.record({ do: fc.constant('junkRow' as const), keyId }) },
    { weight: 3, arbitrary: fc.record({ do: fc.constant('junkEvent' as const), keyId }) },
    { weight: 1, arbitrary: fc.record({ do: fc.constant('junkOnGenuine' as const) }) },
  );

  it('any mix of genuine runs, purges, junk rows and junk events, after every step', async () => {
    // One memory per gateway, kept over all steps and cases, as a running gateway has.
    const known = new Map<GatewayConfig, PairVerdicts>([one, both, bothOtherRedaction].map(c => [c, forgetful()]));
    const seen = { run: 0, none: 0, missing: 0 };
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 7 }), async steps => {
      const actor = `prop-${randomUUID()}`;
      const key = `key-${randomUUID()}`;
      const live: string[] = [];
      for (const s of steps) {
        if (s.do === 'genuine') {
          const r = await propose(configs[s.config], actor, key);
          if (r.kind === 'auto') live.push(await rowId(r.correlationId));
        } else if (s.do === 'seeded') live.push((await seedRun(admin, one, { state: 'pending_approval', actorId: actor, idempotencyKey: key })).id);
        else if (s.do === 'purge') { const id = live.shift(); if (id !== undefined) await purge(id); }
        else if (s.do === 'junkRow') await junkRows(actor, key, 1, s.keyId);
        else if (s.do === 'junkEvent') await junkEvents(app, [junkProposal(actor, key, { keyId: s.keyId })]);
        else if (live[0] !== undefined) await junkEvents(app, [junkProposal(actor, key, { runId: live[0] })]);

        // With every key, whatever REDACTION_HMAC_KEY is: exactly the event walk's answer.
        const was = await look(findProposedRunByEvents, both, actor, key);
        for (const c of [both, bothOtherRedaction]) expect(await look(findProposedRun, c, actor, key, known.get(c))).toBe(was);
        // Without k2: the same run, or a refusal. Never another run, and never "none" while there is one.
        const partial = await look(findProposedRun, one, actor, key, known.get(one));
        if (partial !== 'key_missing') expect(partial).toBe(was);
        seen[partial === null ? 'none' : partial === 'key_missing' ? 'missing' : 'run']++;
      }
    }), { numRuns: 60 });
    // The cases are only worth something if they reach every answer.
    expect(Math.min(seen.run, seen.none, seen.missing)).toBeGreaterThan(0);
  });

  it('two genuine rows under one pair: the one proposed first, on every gateway', async () => {
    const actor = `twins-${randomUUID()}`;
    const first = await seedRun(admin, one, { state: 'pending_approval', actorId: actor, idempotencyKey: 'twins' });
    const second = await seedRun(admin, one, { state: 'pending_approval', actorId: actor, idempotencyKey: 'twins' });
    // The second has the tag of one of the two gateways.
    await asOwner('UPDATE action_runs SET idem_tag = $2 WHERE id = $1', [second.id, idempotencyTag(RED_2, actor, 'twins')]);
    for (const c of [one, oneOtherRedaction]) {
      expect(await look(findProposedRunByEvents, c, actor, 'twins')).toBe(first.id);
      expect(await look(findProposedRun, c, actor, 'twins', forgetful())).toBe(first.id);
    }
  });

  it('more junk rows than two pages: the genuine run is found with this gateway\'s tag, another\'s, or none', async () => {
    for (const tag of ['own', 'other', 'none'] as const) {
      const actor = `pages-${randomUUID()}`;
      await junkRows(actor, 'pages', 1200);
      const id = tag === 'none'
        ? (await seedRun(admin, one, { state: 'pending_approval', actorId: actor, idempotencyKey: 'pages' })).id
        : await rowId(await proposeNew(tag === 'own' ? one : oneOtherRedaction, actor, 'pages'));
      await junkRows(actor, 'pages', 1200);
      expect(await look(findProposedRunByEvents, one, actor, 'pages')).toBe(id);
      const known = forgetful();
      for (let i = 0; i < 2; i++) expect(await look(findProposedRun, one, actor, 'pages', known)).toBe(id);
      // Purged: none, for both.
      await purge(id);
      expect(await look(findProposedRunByEvents, one, actor, 'pages')).toBeNull();
      expect(await look(findProposedRun, one, actor, 'pages', known)).toBeNull();
    }
  });
});

// ── Audit keys ────────────────────────────────────────────────────────────────

describe('audit key ids', () => {
  it('one junk event naming a retired key id doesn\'t block the key (930e1b3: 409 for good)', async () => {
    const actor = `retired-${randomUUID()}`;
    await junkEvents(app, [junkProposal(actor, 'next-key', { keyId: RETIRED })]);
    const id = await proposeNew(one, actor, 'next-key');
    await junkEvents(app, [junkProposal(actor, 'next-key', { keyId: RETIRED })]);
    expect(await propose(one, actor, 'next-key')).toMatchObject({ kind: 'idempotent', correlationId: id });
  });

  it('a genuine row whose audit key is missing from the ring is refused, and found once the key is there', async () => {
    const actor = `missing-${randomUUID()}`;
    const id = await proposeNew(both, actor, 'rotated');
    // Twice: the refusal must not be remembered as "junk", which would free the key.
    for (let i = 0; i < 2; i++) expect(await propose(one, actor, 'rotated')).toEqual({ kind: 'idempotent_unverified' });
    // A gateway with another tag too: its insert would not run into the first row's.
    for (let i = 0; i < 2; i++) expect(await propose(oneOtherRedaction, actor, 'rotated')).toEqual({ kind: 'idempotent_unverified' });
    expect(await propose(both, actor, 'rotated')).toMatchObject({ kind: 'idempotent', correlationId: id });
    expect((await admin.query('SELECT 1 FROM action_runs WHERE actor_id = $1', [actor])).rowCount).toBe(1);
  });

  it('a junk row naming a retired key id refuses a free key until the row is removed, and never hides a genuine run', async () => {
    const actor = `retired-row-${randomUUID()}`;
    const [junk] = await junkRows(actor, 'free', 1, RETIRED);
    expect(await propose(one, actor, 'free')).toEqual({ kind: 'idempotent_unverified' });
    await purge(junk!); // what recover-runs does
    const id = await proposeNew(one, actor, 'free');
    await junkRows(actor, 'free', 1, RETIRED);
    expect(await propose(one, actor, 'free')).toMatchObject({ kind: 'idempotent', correlationId: id });
  });
});

describe('two gateways with different REDACTION_HMAC_KEYs', () => {
  it('the same new key at the same time, with junk rows and events on it: one run', async () => {
    for (let round = 0; round < 10; round++) {
      const actor = `race-${randomUUID()}`;
      await junkRows(actor, 'race', 3);
      await junkEvents(app, [junkProposal(actor, 'race'), junkProposal(actor, 'race', { keyId: RETIRED })]);
      const results = await Promise.all([one, oneOtherRedaction, one, oneOtherRedaction].map(c => propose(c, actor, 'race')));
      expect(results.map(r => r.kind).sort()).toEqual(['auto', 'idempotent', 'idempotent', 'idempotent']);
      expect(new Set(results.map(r => (r as { correlationId: string }).correlationId)).size).toBe(1);
    }
  });
});

// ── Cost ──────────────────────────────────────────────────────────────────────

describe('300k junk proposed events under one (actor, key)', () => {
  const EVENTS = 300_000;
  const KEY = 'flooded';
  beforeAll(async () => {
    for (let i = 0; i < EVENTS; i += 50_000) await junkEvents(app, Array.from({ length: 50_000 }, () => junkProposal(AGENT, KEY)));
  });

  it(`no run: proposals have p95 under ${P95_MS} ms, and so does a key whose genuine run was purged`, async () => {
    const ms: number[] = [];
    for (let i = 0; i < ROUNDS; i++) {
      // The first round: no run was ever there. The others: the run of the round before was purged.
      const id = await timed(ms, () => proposeNew(one, AGENT, KEY));
      await purge(await rowId(id));
    }
    console.log(`proposal, ${EVENTS} junk events under the key: ${shown(ms)}, first ${ms[0]!.toFixed(1)} ms`);
    expect(p95(ms)).toBeLessThan(P95_MS);
  });

  it(`a genuine run: replays have p95 under ${P95_MS} ms`, async () => {
    const id = await proposeNew(one, AGENT, KEY);
    const ms: number[] = [];
    for (let i = 0; i < ROUNDS; i++) expect(await timed(ms, () => propose(one, AGENT, KEY))).toMatchObject({ kind: 'idempotent', correlationId: id });
    console.log(`replay, ${EVENTS} junk events under the key: ${shown(ms)}`);
    expect(p95(ms)).toBeLessThan(P95_MS);
  });
});

describe('100k junk rows under one (actor, key)', () => {
  const ROWS = 100_000;
  const KEY = 'squatted';

  it('the genuine run is found among them; once recover-runs has removed them they cost nothing', async () => {
    const actor = 'squatted-agent';
    await junkRows(actor, KEY, ROWS);
    const known = forgetful();
    const times: Record<string, number[]> = { free: [], freeAgain: [], found: [], after: [] };
    expect(await timed(times['free']!, () => look(findProposedRun, one, actor, KEY, known))).toBeNull();
    expect(await timed(times['freeAgain']!, () => look(findProposedRun, one, actor, KEY, known))).toBeNull();
    const id = await proposeNew(one, actor, KEY);
    expect(await propose(one, actor, KEY)).toMatchObject({ kind: 'idempotent', correlationId: id });
    // The lookup, not the whole request: that also counts the agent's rows for its rate limit (about 50 ms for 100k).
    const genuineId = await rowId(id);
    for (let i = 0; i < ROUNDS; i++) expect(await timed(times['found']!, () => look(findProposedRun, one, actor, KEY, known))).toBe(genuineId);

    await app.end(); // --apply refuses while the gateway's login is connected
    try {
      const keys = both.auditHmacKeys;
      const dry = await recoverRuns(admin, keys, { apply: false });
      await recoverRuns(admin, keys, { apply: true, expectJunk: dry.junkFingerprint, allowRetiredKeys: true, allowUnknownKeys: true, allowFailedVerification: true });
    } finally { openApp(); }
    expect((await admin.query('SELECT 1 FROM action_runs WHERE actor_id = $1', [actor])).rowCount).toBe(1);
    await purge(genuineId);
    for (let i = 0; i < ROUNDS; i++) await purge(await rowId(await timed(times['after']!, () => proposeNew(one, actor, KEY))));

    console.log(`${ROWS} junk rows under the key: no run, first ${times['free']![0]!.toFixed(0)} ms, again ${times['freeAgain']![0]!.toFixed(0)} ms; `
      + `genuine run among them ${shown(times['found']!)}; after recover-runs ${shown(times['after']!)}`);
    expect(p95(times['found']!)).toBeLessThan(P95_MS);
    expect(p95(times['after']!)).toBeLessThan(P95_MS);
  });
});
