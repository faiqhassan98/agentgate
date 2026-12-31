/**
 * Bounded memory, whatever junk the database login has written: each path of the
 * built gateway runs in a process of its own with a small --max-old-space-size, over
 * junk several times that size, and must finish with the right answer.
 *
 * The junk is of the largest size the database accepts per event (16 MiB) and of the
 * shapes that cost most once parsed (measured: millions of empty objects or keys cost
 * about 20 times their text), as well as long strings.
 *
 * Used by test/heap.integration.test.ts (small, in the normal suite) and
 * test/heap/heap.heavy.test.ts (npm run test:heap: 2 GiB, on a disk-backed database).
 */
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { resetAndMigrate } from '../helpers/migrate';
import { seedRun, type SeededRun } from '../helpers/seedRuns';
import { junkRuns, type JunkRun } from '../helpers/junk';
import { storedArray, storedObject, withJsonbCasts } from './jsonbBytes';
import { registerAuditKeyIds } from '../helpers/gatewayProcess';
import { loadConfig, type GatewayConfig } from '@gateway/config';
import { EVENT_READ_BUDGET_BYTES } from '@gateway/db/sizeLimits';

/** The heap limit every path must finish under (docs/operations.md, "Memory"). */
export const HEAP_LIMIT_MB = Number(process.env['HEAP_LIMIT_MB'] ?? 384);
const MiB = 1024 * 1024;
const APP_PW = 'heap-app-pw-not-a-secret';
const AGENT = 'heap-agent';

/**
 * The parsed shapes, worst first, and the bytes of text each repeats (as Postgres prints it).
 * Arrays of objects are stored in Postgres's own form (jsonbBytes.ts); Postgres makes the others.
 */
const SHAPES = {
  emptyObjects: { element: '{}', bytes: 4 },
  smallObjects: { element: '{"a":0}', bytes: 10 },
  manyKeys: { sql: `('{' || (SELECT string_agg('"' || lpad(to_hex(g), 7, '0') || '":0', ',') FROM generate_series(1, $3::int) g) || '}')::jsonb`, bytes: 14 },
  longString: { sql: `jsonb_build_object('a', repeat('x', $3::int))`, bytes: 1 },
} as const;
type Shape = keyof typeof SHAPES;
/** Events of the expensive shapes, so each place gets several; the rest of the junk is long strings (verifying one worst-shape event takes over a second). */
const COSTLY_EVENTS = 24;
const ROTATION: Shape[] = ['emptyObjects', 'manyKeys', 'emptyObjects', 'smallObjects', 'emptyObjects', 'longString'];

export interface HeapFixture {
  agent: string; from: string; to: string;
  pending: SeededRun[]; approved: SeededRun; expired: SeededRun; decided: SeededRun[]; executed: SeededRun[];
  idempotencyKey: string;
  junkRuns: JunkRun[];
  junkEvents: number;
  junkBytes: number;
}

function childEnv(url: string, appUrl: string): NodeJS.ProcessEnv {
  const signing = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
  return {
    PATH: process.env['PATH'], HOME: process.env['HOME'], NODE_ENV: 'test', LOG_LEVEL: 'silent',
    DATABASE_URL: appUrl, HEAP_APP_URL: appUrl, HEAP_ADMIN_URL: url,
    AGENT_ID: AGENT, AGENT_TOKEN: 'heap-agent-token-that-is-32-chars!!',
    APPROVER_ID: 'heap-approver', APPROVER_TOKEN: 'heap-approver-token-that-is-32-chr!',
    AUDIT_HMAC_KEYS: 'k1:heap-audit-key-that-is-32-chars-ok!,k2:heap-audit-key-two-that-is-32-ch', AUDIT_HMAC_ACTIVE_KEY_ID: 'k1',
    PAYLOAD_KEYS: `k1:${'5'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1', REDACTION_HMAC_KEY: 'heap-redaction-key-that-is-32-chars',
    RECEIPT_SIGNING_KEYS: `r1:${signing.toString('base64url')}`, RECEIPT_SIGNING_ACTIVE_KEY_ID: 'r1', EXECUTOR_ENABLED: 'false',
    // The paths send more requests at once than one actor may: memory is tested here, not the throttle.
    RATE_BUCKET_CAPACITY: '10000', RATE_REFILL_PER_SEC: '10000',
    // More requests at once than the child's pool has connections (10, child.cjs); the setting wants a pool twice as large.
    MAX_INFLIGHT_PER_ACTOR: '30', DB_POOL_MAX: '64',
  };
}

export class HeapBed {
  readonly admin: Pool;
  private app!: Pool;
  private env!: NodeJS.ProcessEnv;
  config!: GatewayConfig;
  fixture!: HeapFixture;

  /** `concurrency`: how many requests of each kind the concurrent path sends at the same time. */
  constructor(private readonly url: string, readonly concurrency = { lists: 4, audits: 3, exports: 2, replays: 3, walks: 2 }) { this.admin = new Pool({ connectionString: url, max: 4 }); }

  /** Genuine runs in every state the paths act on, and about `junkBytes` of junk of `eventBytes` each, spread over every place it can hurt. */
  async seed(junkBytes: number, eventBytes = 16 * MiB - 4096): Promise<void> {
    await resetAndMigrate(this.admin);
    await this.admin.query(`ALTER ROLE agentgate_app LOGIN PASSWORD '${APP_PW}'`);
    const u = new URL(this.url);
    const appUrl = `postgres://agentgate_app:${APP_PW}@${u.host}${u.pathname}`;
    this.app = new Pool({ connectionString: appUrl, max: 2 });
    this.env = childEnv(this.url, appUrl);
    const saved = { ...process.env };
    process.env = { ...this.env };
    try { this.config = loadConfig(); } finally { process.env = saved; }
    await registerAuditKeyIds({ ...this.env, AUDIT_HMAC_KEYS: this.env['AUDIT_HMAC_KEYS']!.split(',')[0] }, this.url); // k2: the registerKeys path

    const g = (state: Parameters<typeof seedRun>[2]['state'], more: Partial<Parameters<typeof seedRun>[2]> = {}) => seedRun(this.admin, this.config, {
      state, toolName: 'test_read', actionClass: 'read', riskTier: 1, actorId: AGENT, approvedBy: 'heap-approver', payload: { q: 1 }, ttlSeconds: 86_400,
      catalogVersion: 'heap-catalog', ...more,
    });
    const from = new Date(Date.now() - 86_400_000).toISOString();
    const idempotencyKey = `heap-${randomUUID()}`;
    const pending = [await g('pending_approval', { idempotencyKey }), await g('pending_approval')];
    const approved = await g('approved');
    const expired = await g('pending_approval', { ttlSeconds: 1 });
    const executed = [await g('executed', { viaApproval: true }), await g('executed', { viaApproval: true })];
    const rejected = await g('rejected');
    const junk = [...await junkRuns(this.app, 3, { state: 'pending_approval', actor: AGENT }), ...await junkRuns(this.app, 2, { state: 'approved', actor: AGENT })];

    // Where a junk event hurts: the first proposed event of a junk run (index, lists, exports,
    // recovery), a proof or finishing event naming a genuine run, a proposal under a genuine key,
    // and any type (the audit log, exports' windows, verify-chain).
    // The first six reach every path: the small version stores only that many.
    const sites: Array<{ run: string | null; type: string; key?: string }> = [
      { run: junk[0]!.id, type: 'proposed', key: idempotencyKey }, { run: approved.id, type: 'approved' }, { run: expired.id, type: 'expired' },
      { run: executed[0]!.id, type: 'quorum_vote' }, { run: junk[3]!.id, type: 'proposed' }, { run: executed[1]!.id, type: 'executed' },
      { run: pending[0]!.id, type: 'rejected' }, ...junk.filter((_, i) => i !== 0 && i !== 3).map(j => ({ run: j.id, type: 'proposed' })),
    ];
    const n = Math.max(1, Math.round(junkBytes / eventBytes));
    await withJsonbCasts(this.admin, async () => {
      for (let i = 0; i < n; i++) await this.junk(sites[i % sites.length]!, i < COSTLY_EVENTS ? ROTATION[i % ROTATION.length]! : 'longString', eventBytes, i === 0 ? 'k2' : 'k1');
      // The largest execution results the login can write, on the genuine executed runs.
      const result = storedArray('{}', Math.floor(eventBytes / 4) - 10);
      for (const r of executed) await this.write('UPDATE action_runs SET execution_result = $2::bytea::jsonb WHERE id = $1', [r.id, result]);
    });
    const { rows: [t] } = await this.admin.query<{ n: number; b: string }>(
      `SELECT count(*)::int AS n, sum(byte_size) AS b FROM audit_events WHERE byte_size > 1000000`);
    this.fixture = {
      agent: AGENT, from, to: new Date(Date.now() + 86_400_000).toISOString(), pending, approved, expired, decided: [approved, ...executed, rejected], executed: [...executed, rejected],
      idempotencyKey, junkRuns: junk, junkEvents: t!.n, junkBytes: Number(t!.b),
    };
  }

  /** As the gateway's database login, so every trigger and limit applies. */
  private async write(sql: string, params: unknown[]): Promise<void> {
    const c = await this.app.connect();
    try {
      await c.query('SET statement_timeout = 0');
      await c.query(sql, params);
    } finally { c.release(); }
  }

  private async junk(site: { run: string | null; type: string; key?: string }, shape: Shape, bytes: number, keyId: string): Promise<void> {
    const s = SHAPES[shape];
    const count = Math.floor(bytes / s.bytes) - 100;
    const strings: Record<string, string> = {
      ...(site.run !== null ? { correlation_id: 'junk' } : {}), ...(site.key !== undefined ? { idempotency_key: site.key } : {}),
    };
    const [metadata, params] = 'element' in s
      ? ['$3::bytea::jsonb', [storedObject(storedArray(s.element, count), strings)]]
      : [`${s.sql} || $4::jsonb`, [count, JSON.stringify(strings)]];
    await this.write(
      `INSERT INTO audit_events (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash, payload_redacted, metadata,
                                 prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
       SELECT h.seq_no + 1, $1::uuid, $2, '${AGENT}', 'test_read', repeat('a', 64), NULL, ${metadata},
              h.event_hash, md5(random()::text) || md5(random()::text), '${keyId}', clock_timestamp(), 1
         FROM audit_lock_head() h`,
      [site.run, site.type, ...params]);
  }

  /** Runs one path in its own process; the peak is the largest heap a garbage collection saw. */
  run(path: string, limitMb = HEAP_LIMIT_MB): Promise<{ code: number | null; result: Record<string, unknown>; ms: number; peakMb: number; rssMb: number; stderr: string }> {
    const f = this.fixture;
    const env = { ...this.env, HEAP_FIXTURE: JSON.stringify({
      agent: f.agent, from: f.from, to: f.to, approved: f.approved.id, expired: f.expired.id, idempotencyKey: f.idempotencyKey, concurrency: this.concurrency,
    }) };
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [`--max-old-space-size=${limitMb}`, '--trace-gc', join(__dirname, 'child.cjs'), path], { env });
      let peak = 0;
      let rest = '';
      let answer = '';
      let stderr = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (d: string) => {
        const lines = (rest + d).split('\n');
        rest = lines.pop()!;
        for (const l of lines) {
          if (l.startsWith('HEAP_RESULT ')) { answer = l.slice(12); continue; }
          const m = /ms: [A-Za-z- ()]{1,60} (\d{1,6}\.\d) \(/.exec(l);
          if (m) peak = Math.max(peak, Number(m[1]));
        }
      });
      child.stderr.on('data', (d: Buffer) => { if (stderr.length < 20_000) stderr += d.toString(); });
      child.on('error', reject);
      child.on('close', code => {
        const a = answer ? JSON.parse(answer) as { result: Record<string, unknown>; ms: number; rssMb: number } : { result: {}, ms: 0, rssMb: 0 };
        resolve({ code, ...a, peakMb: Math.round(peak), stderr: stderr.slice(-3000) });
      });
    });
  }

  async close(): Promise<void> { await this.app?.end(); await this.admin.end(); }
}

const sorted = (r: Array<{ id: string }>) => r.map(x => x.id).sort();

/** The paths that change nothing, then the ones that do, with the answer each must give. */
export function heapPaths(bed: () => HeapBed): Array<{ path: string; check: (r: Record<string, unknown>) => void | Promise<void> }> {
  const f = () => bed().fixture;
  const working = () => sorted([...f().pending, f().approved, f().expired]);
  const count = async (sql: string) => (await bed().admin.query<{ n: number }>(sql)).rows[0]!.n;
  return [
    { path: 'index', check: r => { expect(r).toEqual({ entries: working() }); } },
    { path: 'queue', check: r => {
      expect(r).toEqual({ pending: sorted([...f().pending, f().expired]), hidden: 3, unchecked: 0, exact: true, history: sorted(f().executed), verified: true });
    } },
    { path: 'audit', check: async r => {
      expect(r['events']).toBe(await count('SELECT count(*)::int AS n FROM audit_events'));
      expect(r['bytes']).toBeGreaterThan(f().junkBytes / 2);
    } },
    { path: 'verifyChain', check: async r => {
      const first = await count(`SELECT min(seq_no)::int AS n FROM audit_events WHERE byte_size > 1000000`);
      expect(r).toEqual({ exitCode: 1, output: { ok: false, brokenAtSeq: first, reason: 'event_hash mismatch (row altered)' } });
    } },
    { path: 'walkChain', check: r => { expect(r['bad']).toBe(f().junkEvents); expect(r['good']).toBeGreaterThan(10); } },
    { path: 'registerKeys', check: r => { expect(r).toEqual({ refused: true, registered: ['k1', 'k2'], overridden: ['k2'] }); } },
    { path: 'replay', check: r => { expect(r).toEqual({ run: f().pending[0]!.id }); } },
    { path: 'append', check: r => { expect(r).toEqual({ type: 'circuit_tripped' }); } },
    { path: 'repair', check: r => { expect(r).toEqual({ proven: sorted(f().decided), refused: 0 }); } },
    { path: 'evidence', check: r => {
      expect((r['runs'] as unknown[])).toHaveLength(7);
      for (const x of r['runs'] as Array<{ cid: string; resultUnverified: boolean }>) {
        expect(x.resultUnverified).toBe([f().executed[0], f().executed[1]].some(e => e!.correlationId === x.cid));
      }
      expect(r['excluded']).toMatchObject({ count: 5, unverified_proposal: 5, unproven: 0 });
      expect(r['signed']).toBe(true);
    } },
  ];
}

export function mutatingPaths(bed: () => HeapBed): ReturnType<typeof heapPaths> {
  const f = () => bed().fixture;
  return [
    { path: 'concurrent', check: r => {
      const answers = r['answers'] as Array<[string, unknown]>;
      const all = (k: string) => answers.filter(a => a[0] === k).map(a => a[1]);
      const n = bed().concurrency;
      expect(all('queue')).toEqual(Array(n.lists).fill(sorted([...f().pending, f().expired])));
      expect(all('history')).toHaveLength(n.lists);
      for (const h of all('history')) expect(h).toEqual(expect.arrayContaining(sorted(f().executed)));
      expect(all('audit')).toEqual(Array(n.audits).fill(true));
      expect(all('evidence')).toEqual(Array(n.exports).fill(7));
      expect(all('replay')).toEqual(Array(n.replays).fill(f().pending[0]!.id));
      expect(all('walk')).toEqual(Array(n.walks).fill(true));
      expect(r).toMatchObject({ held: 0, waiting: 0, executedBeforeTheRest: true });
      expect(r['peakBudget']).toBeLessThanOrEqual(EVENT_READ_BUDGET_BYTES);
    } },
    // The concurrent path executed the approved run; the executor path then finds nothing more to do.
    { path: 'executor', check: r => { expect(r).toEqual({ state: 'executed' }); } },
    { path: 'sweeper', check: r => { expect(r).toEqual({ expired: 1, state: 'expired' }); } },
    { path: 'recover', check: r => { expect(r).toEqual({ genuine: 7, junk: 5, left: 7 }); } },
  ];
}
