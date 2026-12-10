import { Pool } from 'pg';
import { appendAuditEvent, loadChain } from '../src/audit/writer';
import { resetAndMigrate } from './helpers/migrate';
import { verifyChain } from '../src/audit/chain';
import { applyEvent } from '../src/state-machine/repository';
import { ReasonCode } from '../src/errors/codes';
import { makeKeyRing } from '../src/config';

const KEY = makeKeyRing('integration-key');
const url = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@localhost:5432/agentgate_test';
const admin = new Pool({ connectionString: url });
const gw = new Pool({ connectionString: url, options: '-c role=gateway_role' });

beforeAll(async () => {
  await resetAndMigrate(admin);
});
afterAll(async () => { await gw.end(); await admin.end(); });

async function newPendingRun(actor = 'agent-1') {
  const { rows } = await admin.query(
    `INSERT INTO action_runs (idempotency_key, correlation_id, tool_name, action_class, actor_id,
       payload_hash, current_state, risk_tier, ttl_expires_at)
     VALUES (gen_random_uuid()::text, gen_random_uuid()::text, 'github.create_pull_request', 'write', $1,
       repeat('a',64), 'pending_approval', 2, NOW() + interval '5 minutes') RETURNING id, correlation_id`, [actor]);
  await admin.query(`INSERT INTO pending_approval (correlation_id, action_run_id, payload_hash, ttl_expires_at)
     VALUES ($1, $2, repeat('a',64), NOW() + interval '5 minutes')`, [rows[0].correlation_id, rows[0].id]);
  return rows[0].id as string;
}

test('100 concurrent appends produce one valid, gap-free chain', async () => {
  await Promise.all(Array.from({ length: 100 }, async (_, i) => {
    const c = await gw.connect();
    try {
      await c.query('BEGIN');
      await appendAuditEvent(c, { actionRunId: '00000000-0000-0000-0000-000000000000', eventType: 'proposed',
        actorId: `a${i}`, toolName: 't', payloadHash: 'p'.repeat(64) }, KEY, new Date());
      await c.query('COMMIT');
    } finally { c.release(); }
  }));
  const c = await gw.connect();
  try { expect(verifyChain(await loadChain(c), KEY)).toMatchObject({ valid: true, count: 100 }); }
  finally { c.release(); }
});

test('rolled-back append leaves no gap', async () => {
  const c = await gw.connect();
  try {
    await c.query('BEGIN');
    await appendAuditEvent(c, { actionRunId: '00000000-0000-0000-0000-000000000000', eventType: 'x',
      actorId: 'a', toolName: 't', payloadHash: 'p'.repeat(64) }, KEY, new Date());
    await c.query('ROLLBACK');
    expect(verifyChain(await loadChain(c), KEY).valid).toBe(true);
  } finally { c.release(); }
});

test.each([
  ['UPDATE', `UPDATE audit_events SET actor_id = 'x'`],
  ['DELETE', `DELETE FROM audit_events`],
  ['TRUNCATE', `TRUNCATE audit_events`],
])('%s on audit_events is refused even for the admin role', async (_, sql) => {
  await expect(admin.query(sql)).rejects.toThrow(/append-only/);
});

test('gateway_role has no UPDATE privilege on audit_events', async () => {
  await expect(gw.query(`UPDATE audit_events SET actor_id = 'x'`)).rejects.toThrow(/permission denied/);
});

test.each([
  ['UPDATE', `UPDATE tool_catalogs SET version = 'x' WHERE false`],
  ['DELETE', `DELETE FROM tool_catalogs WHERE false`],
  ['TRUNCATE', `TRUNCATE tool_catalogs`],
])('%s on tool_catalogs is refused even for the admin role', async (_, sql) => {
  await expect(admin.query(sql)).rejects.toThrow(/append-only/);
});

test('concurrent approve + reject: exactly one wins, queue row removed', async () => {
  const id = await newPendingRun();
  const results = await Promise.all([
    applyEvent(gw, id, { type: 'approve', approverId: 'human-1', payloadHash: 'a'.repeat(64), now: new Date() }, KEY),
    applyEvent(gw, id, { type: 'reject', approverId: 'human-2' }, KEY),
  ]);
  expect(results.filter(r => r.ok)).toHaveLength(1);
  expect(results.find(r => !r.ok)).toMatchObject({ reason: expect.stringMatching(/STATE_CONFLICT|INVALID_TRANSITION/) });
  const q = await admin.query('SELECT 1 FROM pending_approval WHERE action_run_id = $1', [id]);
  expect(q.rowCount).toBe(0);
});

test('self-approval is refused by the machine and by the DB constraint', async () => {
  const id = await newPendingRun('agent-1');
  expect(await applyEvent(gw, id, { type: 'approve', approverId: 'agent-1', payloadHash: 'a'.repeat(64), now: new Date() }, KEY))
    .toEqual({ ok: false, reason: ReasonCode.SELF_APPROVAL_FORBIDDEN });
  await expect(admin.query(`UPDATE action_runs SET approved_by = actor_id WHERE id = $1`, [id])).rejects.toThrow(/no_self_approval/);
});

test('whole chain still verifies after all of the above', async () => {
  const c = await gw.connect();
  try { expect(verifyChain(await loadChain(c), KEY).valid).toBe(true); } finally { c.release(); }
});