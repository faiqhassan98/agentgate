/**
 * Integration tests for the db-mode identity system:
 *   - DbTokenIdentityProvider: auth, rotation, disabling
 *   - manage-identity CLI helpers (direct function testing)
 *   - trigger enforcement: immutable fields, state machine, no-delete
 *   - app-role permissions: INSERT/UPDATE/DELETE on identities must fail
 *   - peekLimit flood test: exhausted IP gate prevents DB queries
 *   - Attack tests: disabled mid-rotation, token A never auths as B, etc.
 */
import { Pool, PoolClient } from 'pg';
import { createHmac, timingSafeEqual, randomBytes } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { adminSeed } from './helpers/adminSeed';
import { makeKeyRing } from '../src/config';
import { GENESIS_HASH } from '../src/audit/chain';
import { appendAuditEvent } from '../src/audit/writer';
import { DbTokenIdentityProvider } from '../src/auth/dbIdentity';
import { createIpAuthBucket } from '../src/middleware/ipAuthBucket';
import type { Request } from 'express';

const DB_URL       = process.env['DATABASE_URL'] ?? 'postgres://postgres:postgres@127.0.0.1:5432/agentgate_test';
const APP_DB_URL   = process.env['DATABASE_URL_APP'] ?? DB_URL.replace(/\/\/[^@]+@/, '//agentgate_app:agentgate_app_pw@');

// Use the admin (superuser) pool for setup and the app pool to test permissions.
let adminPool: Pool;
let appPool: Pool;

const PEPPER   = 'test-identity-pepper-32-chars!!ok';
const AUDIT_KEY = 'db-id-test-audit-key-32chars-ok!';
const keyRing  = makeKeyRing(AUDIT_KEY, 'k1');

function hmacToken(token: string): Buffer {
  return createHmac('sha256', PEPPER).update(token).digest();
}

function makeToken(): string {
  return randomBytes(32).toString('hex');
}

/** Insert an identity row via the admin pool (bypasses app-role restrictions). */
async function insertIdentity(opts: {
  id: string;
  role: 'agent' | 'approver';
  token: string;
  displayName?: string;
}): Promise<void> {
  const hash = hmacToken(opts.token);
  await adminPool.query(
    `INSERT INTO identities (id, role, token_hash, display_name) VALUES ($1, $2, $3, $4)`,
    [opts.id, opts.role, hash, opts.displayName ?? null],
  );
}

/** Append an identity audit event via the admin pool. */
async function auditIdentityEvent(eventType: string, identityId: string, role: string): Promise<void> {
  const client = await adminPool.connect();
  try {
    await client.query('BEGIN');
    await appendAuditEvent(client, {
      actionRunId: null,
      eventType,
      actorId: identityId,
      toolName: 'manage-identity',
      payloadHash: GENESIS_HASH,
      metadata: { identity_id: identityId, role, by: 'test' },
    }, keyRing);
    await client.query('COMMIT');
  } finally {
    client.release();
  }
}

/** Create a fake express Request with an Authorization header. */
function makeReq(token: string | null): Request {
  return {
    headers: { authorization: token ? `Bearer ${token}` : undefined },
    ip: '127.0.0.1',
  } as unknown as Request;
}

beforeAll(async () => {
  adminPool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(adminPool);

  // Create a login role for the app pool (inherits gateway_role grants).
  await adminPool.query(`
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgate_app') THEN
        CREATE ROLE agentgate_app LOGIN PASSWORD 'agentgate_app_pw' IN ROLE gateway_role;
      ELSE
        ALTER ROLE agentgate_app PASSWORD 'agentgate_app_pw' LOGIN;
        GRANT gateway_role TO agentgate_app;
      END IF;
    END $$
  `);

  const appUrl = DB_URL.replace(/\/\/postgres:[^@]+@/, '//agentgate_app:agentgate_app_pw@');
  appPool = new Pool({ connectionString: appUrl });
});

afterAll(async () => {
  await adminPool.end();
  await appPool.end().catch(() => { /* ignore if not created */ });
});

// ---------------------------------------------------------------------------
// 1. Basic auth
// ---------------------------------------------------------------------------

describe('DbTokenIdentityProvider — basic auth', () => {
  const idp = () => new DbTokenIdentityProvider(adminPool, PEPPER);

  it('returns null when Authorization header is missing', async () => {
    expect(await idp().identify(makeReq(null))).toBeNull();
  });

  it('returns null for a token that does not match any identity', async () => {
    expect(await idp().identify(makeReq(makeToken()))).toBeNull();
  });

  it('identifies an agent by its current token_hash', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'idp-agent-1', role: 'agent', token });
    const identity = await idp().identify(makeReq(token));
    expect(identity).toEqual({ actorId: 'idp-agent-1', role: 'agent' });
  });

  it('identifies an approver by its current token_hash', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'idp-approver-1', role: 'approver', token });
    const identity = await idp().identify(makeReq(token));
    expect(identity).toEqual({ actorId: 'idp-approver-1', role: 'approver' });
  });

  it('token of identity A never authenticates as identity B', async () => {
    const tA = makeToken();
    const tB = makeToken();
    await insertIdentity({ id: 'idp-a', role: 'agent',    token: tA });
    await insertIdentity({ id: 'idp-b', role: 'approver', token: tB });

    const withA = await idp().identify(makeReq(tA));
    const withB = await idp().identify(makeReq(tB));
    expect(withA?.actorId).toBe('idp-a');
    expect(withB?.actorId).toBe('idp-b');
    expect(await idp().identify(makeReq(tA))).not.toMatchObject({ actorId: 'idp-b' });
    expect(await idp().identify(makeReq(tB))).not.toMatchObject({ actorId: 'idp-a' });
  });
});

// ---------------------------------------------------------------------------
// 2. Token rotation
// ---------------------------------------------------------------------------

describe('DbTokenIdentityProvider — rotation', () => {
  const idp = () => new DbTokenIdentityProvider(adminPool, PEPPER);

  it('identifies by token_next_hash after rotate, before commit', async () => {
    const t1 = makeToken(); const t2 = makeToken();
    await insertIdentity({ id: 'idp-rot-1', role: 'agent', token: t1 });
    const h2 = hmacToken(t2);
    await adminPool.query(`UPDATE identities SET token_next_hash = $2 WHERE id = $1`, ['idp-rot-1', h2]);

    const withT1 = await idp().identify(makeReq(t1));
    const withT2 = await idp().identify(makeReq(t2));
    expect(withT1?.actorId).toBe('idp-rot-1');
    expect(withT2?.actorId).toBe('idp-rot-1');
  });

  it('after commit: old token rejected, new token accepted', async () => {
    const t1 = makeToken(); const t2 = makeToken();
    await insertIdentity({ id: 'idp-rot-2', role: 'agent', token: t1 });
    const h2 = hmacToken(t2);
    await adminPool.query(`UPDATE identities SET token_next_hash = $2 WHERE id = $1`, ['idp-rot-2', h2]);
    // Commit: token_hash = old.token_next_hash, token_next_hash = NULL
    await adminPool.query(
      `UPDATE identities SET token_hash = token_next_hash, token_next_hash = NULL WHERE id = $1`,
      ['idp-rot-2'],
    );

    expect(await idp().identify(makeReq(t1))).toBeNull();
    expect(await idp().identify(makeReq(t2))).toMatchObject({ actorId: 'idp-rot-2' });
  });
});

// ---------------------------------------------------------------------------
// 3. Disabled identity
// ---------------------------------------------------------------------------

describe('DbTokenIdentityProvider — disabled', () => {
  const idp = () => new DbTokenIdentityProvider(adminPool, PEPPER);

  it('disabled identity: token rejected after disable', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'idp-dis-1', role: 'agent', token });
    expect(await idp().identify(makeReq(token))).not.toBeNull();
    await adminPool.query(`UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1`, ['idp-dis-1']);
    expect(await idp().identify(makeReq(token))).toBeNull();
  });

  it('disabled mid-rotation: both old and new token rejected', async () => {
    const t1 = makeToken(); const t2 = makeToken();
    await insertIdentity({ id: 'idp-dis-rot', role: 'approver', token: t1 });
    const h2 = hmacToken(t2);
    await adminPool.query(`UPDATE identities SET token_next_hash = $2 WHERE id = $1`, ['idp-dis-rot', h2]);
    // Confirm both work before disable
    expect(await idp().identify(makeReq(t1))).not.toBeNull();
    expect(await idp().identify(makeReq(t2))).not.toBeNull();
    // Disable
    await adminPool.query(`UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1`, ['idp-dis-rot']);
    // Both must be rejected
    expect(await idp().identify(makeReq(t1))).toBeNull();
    expect(await idp().identify(makeReq(t2))).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 4. id CHECK constraint
// ---------------------------------------------------------------------------

describe('identities id CHECK constraint', () => {
  it('accepts valid ids: alphanumeric, dots, underscores, @, colon, hyphen', async () => {
    for (const id of ['x0', 'a-b', 'user@domain', 'k:v', 'dot.sep', '_under']) {
      await expect(
        adminPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
          [id, hmacToken(makeToken())]),
      ).resolves.not.toThrow();
    }
  });

  it('rejects empty id', async () => {
    await expect(
      adminPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['', hmacToken(makeToken())]),
    ).rejects.toThrow();
  });

  it('rejects id with 129 chars', async () => {
    await expect(
      adminPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['a'.repeat(129), hmacToken(makeToken())]),
    ).rejects.toThrow();
  });

  it('accepts id with 128 chars', async () => {
    const id = 'a'.repeat(128);
    await expect(
      adminPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        [id, hmacToken(makeToken())]),
    ).resolves.not.toThrow();
  });

  it('rejects id with control characters', async () => {
    await expect(
      adminPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['ab\x01cd', hmacToken(makeToken())]),
    ).rejects.toThrow();
  });

  it('rejects id with backslash', async () => {
    await expect(
      adminPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['a\\b', hmacToken(makeToken())]),
    ).rejects.toThrow();
  });
});

// ---------------------------------------------------------------------------
// 5. Trigger: immutable fields
// ---------------------------------------------------------------------------

describe('identities trigger — immutable fields', () => {
  it('rejects update to id', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'trg-imm-id', role: 'agent', token });
    await expect(
      adminPool.query(`UPDATE identities SET id = 'other-id' WHERE id = $1`, ['trg-imm-id']),
    ).rejects.toThrow(/immutable/);
  });

  it('rejects update to role', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'trg-imm-role', role: 'agent', token });
    await expect(
      adminPool.query(`UPDATE identities SET role = 'approver' WHERE id = $1`, ['trg-imm-role']),
    ).rejects.toThrow(/immutable/);
  });

  it('rejects update to created_at', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'trg-imm-ts', role: 'agent', token });
    await expect(
      adminPool.query(`UPDATE identities SET created_at = now() - interval '1 day' WHERE id = $1`, ['trg-imm-ts']),
    ).rejects.toThrow(/immutable/);
  });
});

// ---------------------------------------------------------------------------
// 6. Trigger: state machine
// ---------------------------------------------------------------------------

describe('identities trigger — state machine', () => {
  it('rejects rotate twice without commit', async () => {
    const t1 = makeToken(); const t2 = makeToken(); const t3 = makeToken();
    await insertIdentity({ id: 'trg-sm-dbl', role: 'agent', token: t1 });
    await adminPool.query(`UPDATE identities SET token_next_hash = $2 WHERE id = $1`, ['trg-sm-dbl', hmacToken(t2)]);
    await expect(
      adminPool.query(`UPDATE identities SET token_next_hash = $2 WHERE id = $1`, ['trg-sm-dbl', hmacToken(t3)]),
    ).rejects.toThrow(/rotate/);
  });

  it('rejects commit without prior rotate', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'trg-sm-norot', role: 'agent', token });
    await expect(
      adminPool.query(`UPDATE identities SET token_hash = $2, token_next_hash = NULL WHERE id = $1`,
        ['trg-sm-norot', hmacToken(makeToken())]),
    ).rejects.toThrow(/commit/);
  });

  it('rejects re-enable after disable', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'trg-sm-reenable', role: 'agent', token });
    await adminPool.query(`UPDATE identities SET disabled_at = clock_timestamp() WHERE id = $1`, ['trg-sm-reenable']);
    await expect(
      adminPool.query(`UPDATE identities SET disabled_at = NULL WHERE id = $1`, ['trg-sm-reenable']),
    ).rejects.toThrow(/re-enabled/);
  });

  it('rejects DELETE on any identity', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'trg-sm-del', role: 'agent', token });
    await expect(
      adminPool.query(`DELETE FROM identities WHERE id = $1`, ['trg-sm-del']),
    ).rejects.toThrow(/deleted/);
  });
});

// ---------------------------------------------------------------------------
// 7. App-role permission tests
// ---------------------------------------------------------------------------

describe('identities — app-role permissions', () => {
  it('app role can SELECT from identities', async () => {
    const { rowCount } = await appPool.query('SELECT 1 FROM identities LIMIT 1');
    expect(rowCount).toBeDefined();
  });

  it('app role cannot INSERT into identities', async () => {
    await expect(
      appPool.query(`INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['app-role-insert', hmacToken(makeToken())]),
    ).rejects.toThrow(/permission/i);
  });

  it('app role cannot UPDATE identities', async () => {
    // Insert first as admin
    const token = makeToken();
    await insertIdentity({ id: 'app-role-upd', role: 'agent', token });
    await expect(
      appPool.query(`UPDATE identities SET display_name = 'x' WHERE id = $1`, ['app-role-upd']),
    ).rejects.toThrow(/permission/i);
  });

  it('app role cannot DELETE from identities', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'app-role-del', role: 'agent', token });
    await expect(
      appPool.query(`DELETE FROM identities WHERE id = $1`, ['app-role-del']),
    ).rejects.toThrow(/permission/i);
  });
});

// ---------------------------------------------------------------------------
// 8. peekLimit flood test: exhausted IP gate prevents DB queries
// ---------------------------------------------------------------------------

describe('peekLimit — exhausted IP gate prevents DB queries', () => {
  it('N bad tokens beyond the burst produce no extra DB queries once gate is exhausted', async () => {
    const token = makeToken();
    await insertIdentity({ id: 'flood-agent', role: 'agent', token });

    const idp = new DbTokenIdentityProvider(adminPool, PEPPER);
    expect(idp.requiresPreAuthGate).toBe(true);

    const ipBucket = createIpAuthBucket({ burst: 2, perMinute: 60 });

    let dbQueryCount = 0;
    const countingPool = new Pool({ connectionString: DB_URL });

    // Wrap pool.query to count calls
    const origQuery = countingPool.query.bind(countingPool) as typeof countingPool.query;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (countingPool as any).query = function(this: unknown, ...args: [any, ...any[]]) {
      if (typeof args[0] === 'string' && (args[0] as string).includes('identities')) dbQueryCount++;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      return (origQuery as any).apply(this, args);
    };

    const countingIdp = new DbTokenIdentityProvider(countingPool, PEPPER);

    const makeIpReq = (badToken: string): Request =>
      ({ headers: { authorization: `Bearer ${badToken}` }, ip: '10.0.0.1' }) as unknown as Request;

    // First 2 bad tokens: gate not yet exhausted, DB queries happen
    for (let i = 0; i < 2; i++) {
      const req = makeIpReq(makeToken());
      const peek = ipBucket.gate.peekLimit(req);
      if (!peek.limited) await countingIdp.identify(req);
      ipBucket.gate.onAuthFailure(req);
    }

    const queriesAfterBurst = dbQueryCount;

    // Next 5 bad tokens: gate exhausted, peekLimit blocks them before DB
    for (let i = 0; i < 5; i++) {
      const req = makeIpReq(makeToken());
      const peek = ipBucket.gate.peekLimit(req);
      if (!peek.limited) await countingIdp.identify(req);
      // Don't call onAuthFailure — these never reach auth
    }

    // No new queries after burst is exhausted
    expect(dbQueryCount).toBe(queriesAfterBurst);

    ipBucket.stop();
    await countingPool.end();
  });
});

// ---------------------------------------------------------------------------
// 9. Audit: identity events are chained and verifiable
// ---------------------------------------------------------------------------

describe('identity audit events', () => {
  it('appends identity_created event with null action_run_id', async () => {
    const id = 'audit-create-1';
    await insertIdentity({ id, role: 'agent', token: makeToken() });
    await auditIdentityEvent('identity_created', id, 'agent');

    const { rows } = await adminPool.query(
      `SELECT event_type, action_run_id, metadata FROM audit_events WHERE actor_id = $1 ORDER BY seq_no`,
      [id],
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].event_type).toBe('identity_created');
    expect(rows[0].action_run_id).toBeNull();
    expect(rows[0].metadata).toMatchObject({ identity_id: id, role: 'agent', by: 'test' });
  });

  it('identity_rotated, identity_committed, identity_disabled all use null action_run_id', async () => {
    const id = 'audit-all-1';
    await insertIdentity({ id, role: 'approver', token: makeToken() });
    for (const et of ['identity_created', 'identity_rotated', 'identity_committed', 'identity_disabled']) {
      await auditIdentityEvent(et, id, 'approver');
    }
    const { rows } = await adminPool.query(
      `SELECT event_type, action_run_id FROM audit_events WHERE actor_id = $1 ORDER BY seq_no`,
      [id],
    );
    expect(rows).toHaveLength(4);
    for (const row of rows) {
      expect(row.action_run_id).toBeNull();
    }
  });

  it('non-identity events cannot have null action_run_id (DB constraint)', async () => {
    const client = await adminPool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query<{ seq_no: string; event_hash: string }>(
        'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1',
      );
      const head = rows[0]!;
      await expect(
        client.query(
          `INSERT INTO audit_events
             (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
              prev_event_hash, event_hash, hmac_key_id, created_at, hash_version)
           VALUES ($1, NULL, 'proposed', 'x', 'x', $2, $3, $4, 'k1', clock_timestamp(), 1)`,
          [Number(head.seq_no) + 1, 'a'.repeat(64), head.event_hash, 'b'.repeat(64)],
        ),
      ).rejects.toThrow(/chk_audit_run_id_null/);
      await client.query('ROLLBACK');
    } finally {
      client.release();
    }
  });
});

// ---------------------------------------------------------------------------
// 10. Migration 018 — UNIQUE hash constraints
//     Mutation: replacing the UNIQUE constraint with CHECK(true) must fail these tests.
// ---------------------------------------------------------------------------

describe('migration 018 — UNIQUE on token_hash', () => {
  it('duplicate token_hash insert is rejected', async () => {
    const hash = hmacToken(makeToken());
    await adminPool.query(
      `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
      ['uniq-018-a', hash],
    );
    await expect(
      adminPool.query(
        `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['uniq-018-b', hash],
      ),
    ).rejects.toThrow(/unique|duplicate/i);
  });

  it('duplicate token_hash insert is rejected even with session_replication_role=replica', async () => {
    // session_replication_role=replica skips row-level triggers but NOT index constraints.
    const client = await adminPool.connect();
    try {
      await client.query("SET session_replication_role = replica");
      const hash = hmacToken(makeToken());
      await client.query(
        `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
        ['uniq-018-c', hash],
      );
      await expect(
        client.query(
          `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
          ['uniq-018-d', hash],
        ),
      ).rejects.toThrow(/unique|duplicate/i);
    } finally {
      await client.query("SET session_replication_role = DEFAULT").catch(() => {});
      client.release();
    }
  });

  it('token_next_hash colliding with another identity token_hash is rejected', async () => {
    const tA = makeToken();
    const tB = makeToken();
    const hashA = hmacToken(tA);
    const hashB = hmacToken(tB);

    // Insert identity A with its own hash
    await adminPool.query(
      `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
      ['uniq-018-e', hashA],
    );
    // Insert identity B, then try to rotate B's next hash to A's current hash
    await adminPool.query(
      `INSERT INTO identities (id, role, token_hash) VALUES ($1, 'agent', $2)`,
      ['uniq-018-f', hashB],
    );

    // Setting token_next_hash = hashA should be rejected (conflicts with identity A's token_hash)
    await expect(
      adminPool.query(
        `UPDATE identities SET token_next_hash = $1 WHERE id = $2`,
        [hashA, 'uniq-018-f'],
      ),
    ).rejects.toThrow(/conflicts|constraint|integrity/i);
  });
});

// ---------------------------------------------------------------------------
// Attack tests
// ---------------------------------------------------------------------------

describe('attack tests', () => {
  const idp = () => new DbTokenIdentityProvider(adminPool, PEPPER);

  it('forged actor_id in body is ignored — identity comes from token only', async () => {
    // We simulate this by inserting as 'atk-actor' and verifying the actorId
    // is taken from the row, not from any request body field.
    const token = makeToken();
    await insertIdentity({ id: 'atk-actor', role: 'agent', token });
    const req = makeReq(token);
    // Simulate a crafted body (IdentityProvider must not read from req.body)
    (req as unknown as Record<string, unknown>).body = { actor_id: 'evil-id', approved_by: 'evil' };
    const identity = await idp().identify(req);
    expect(identity?.actorId).toBe('atk-actor');
  });
});
