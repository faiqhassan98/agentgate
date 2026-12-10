/**
 * Integration tests for the agentgate_app least-privilege role.
 *
 * Verifies that after migration 003_app_role.sql:
 *  - agentgate_app is NOT a superuser
 *  - appendAuditEvent succeeds (INSERT on audit_events is allowed)
 *  - UPDATE, DELETE and TRUNCATE on audit_events are blocked (append-only guarantee)
 *
 * Requires DATABASE_URL pointing to a Postgres instance where the connecting
 * user has superuser rights (to set the test password and reset schema).
 */
import { Pool } from 'pg';
import { appendAuditEvent } from '../src/audit/writer';
import { resetAndMigrate } from './helpers/migrate';
import { makeKeyRing } from '../src/config';
import { systemClock } from '../src/clock';

const DB_URL   = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const APP_PASS = 'test-app-password-not-for-prod';

// Admin pool — has superuser rights to set the role password and reset schema
const admin = new Pool({ connectionString: DB_URL });

// App pool — connects as agentgate_app (the role created by 003_app_role.sql)
const appUrl = DB_URL.replace(
  /postgres:\/\/[^@]+@/,
  `postgres://agentgate_app:${APP_PASS}@`,
);
let appPool: Pool;

beforeAll(async () => {
  await resetAndMigrate(admin);

  // Set a known test password so appPool can authenticate
  await admin.query(`ALTER ROLE agentgate_app PASSWORD '${APP_PASS}'`);

  appPool = new Pool({ connectionString: appUrl });
});

afterAll(async () => {
  if (appPool) await appPool.end();
  await admin.end();
});

test('agentgate_app is not a superuser', async () => {
  const { rows } = await appPool.query<{ rolsuper: boolean }>(
    'SELECT rolsuper FROM pg_roles WHERE rolname = current_user',
  );
  expect(rows[0]?.rolsuper).toBe(false);
});

test('agentgate_app can INSERT into audit_events via appendAuditEvent', async () => {
  const client = await appPool.connect();
  try {
    await client.query('BEGIN');
    const ev = await appendAuditEvent(
      client,
      {
        actionRunId: '00000000-0000-0000-0000-000000000001',
        eventType: 'proposed',
        actorId: 'app-role-test-actor',
        toolName: 'test_tool',
        payloadHash: 'a'.repeat(64),
      },
      makeKeyRing('app-role-test-key'),
      systemClock,
    );
    await client.query('COMMIT');
    expect(ev.seqNo).toBeGreaterThanOrEqual(1);
  } finally {
    client.release();
  }
});

test.each([
  ['UPDATE', `UPDATE audit_events SET actor_id = 'x'`],
  ['DELETE', `DELETE FROM audit_events`],
  ['TRUNCATE', `TRUNCATE audit_events`],
])('agentgate_app cannot %s audit_events', async (_label, sql) => {
  await expect(appPool.query(sql)).rejects.toThrow();
});
