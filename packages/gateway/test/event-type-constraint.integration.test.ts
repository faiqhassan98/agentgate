/**
 * Parity test: the AUDIT_EVENT_TYPES constant in chain.ts must exactly match
 * the event_type IN (...) CHECK constraint in audit_events.
 *
 * Also verifies that each type in AUDIT_EVENT_TYPES is accepted by the DB
 * and that types outside the list are rejected.
 */
import { Pool } from 'pg';
import { resetAndMigrate } from './helpers/migrate';
import { AUDIT_EVENT_TYPES } from '../src/audit/chain';
import { randomUUID } from 'node:crypto';
import { testDatabaseUrl } from './helpers/testDb';

const DB_URL = testDatabaseUrl();

let pool: Pool;

beforeAll(async () => {
  pool = new Pool({ connectionString: DB_URL });
  await resetAndMigrate(pool);
});

afterAll(async () => {
  await pool.end();
});

// ---------------------------------------------------------------------------
// Extract constraint values from the DB
// ---------------------------------------------------------------------------

async function getDbEventTypes(): Promise<string[]> {
  const { rows } = await pool.query<{ consrc: string }>(`
    SELECT pg_get_constraintdef(oid) AS consrc
    FROM pg_constraint
    WHERE conname = 'chk_audit_events_event_type'
      AND conrelid = 'audit_events'::regclass
  `);
  if (!rows[0]) throw new Error('chk_audit_events_event_type constraint not found');

  // Parse the IN (...) list from the constraint definition
  // e.g. CHECK ((event_type = ANY (ARRAY['proposed', 'executing', ...])))
  // or   CHECK (event_type IN ('proposed', 'executing', ...))
  const src = rows[0].consrc;
  const matches = src.match(/'([^']+)'/g);
  if (!matches) throw new Error(`Could not parse event types from: ${src}`);
  return matches.map(m => m.replace(/'/g, '')).sort();
}

// ---------------------------------------------------------------------------
// Parity test
// ---------------------------------------------------------------------------

test('AUDIT_EVENT_TYPES matches the DB chk_audit_events_event_type constraint', async () => {
  const dbTypes = await getDbEventTypes();
  const tsTypes = [...AUDIT_EVENT_TYPES].sort();
  expect(tsTypes).toEqual(dbTypes);
});

// ---------------------------------------------------------------------------
// DB accepts every type in AUDIT_EVENT_TYPES
// ---------------------------------------------------------------------------

test('DB accepts every event_type in AUDIT_EVENT_TYPES', async () => {
  const client = await pool.connect();
  try {
    // For action event types (non-identity), we need action_run_id; for identity types, it's null.
    const identityTypes = new Set(['identity_created', 'identity_rotated', 'identity_committed', 'identity_disabled', 'circuit_tripped']);

    for (const eventType of AUDIT_EVENT_TYPES) {
      await client.query('BEGIN');
      const { rows } = await client.query<{ seq_no: string; event_hash: string }>(
        'SELECT seq_no, event_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE',
      );
      const head = rows[0]!;
      const nextSeq = Number(head.seq_no) + 1;

      let runId: string | null = null;
      if (!identityTypes.has(eventType)) {
        // Insert a stub action_run to satisfy FK (if any) — but audit_events has no FK on action_run_id,
        // so just pass a valid UUID.
        runId = randomUUID();
      }

      await expect(
        client.query(
          `INSERT INTO audit_events
             (seq_no, action_run_id, event_type, actor_id, tool_name, payload_hash,
              prev_event_hash, event_hash, hmac_key_id, created_at, hash_version, metadata)
           VALUES ($1, $2, $3, 'parity-actor', 'parity-tool', $4, $5, $6, 'k1', clock_timestamp(), 1, $7::jsonb)`,
          // Run events must name their correlation_id (migration 026).
          [nextSeq, runId, eventType, 'a'.repeat(64), head.event_hash, 'b'.repeat(64),
            runId ? JSON.stringify({ correlation_id: 'parity-corr' }) : null],
        ),
      ).resolves.not.toThrow();

      await client.query(
        'UPDATE audit_chain_head SET seq_no = $1, event_hash = $2 WHERE id = 1',
        [nextSeq, 'b'.repeat(64)],
      );
      await client.query('COMMIT');
    }
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// DB rejects unknown event_type
// ---------------------------------------------------------------------------

test('DB rejects an event_type not in AUDIT_EVENT_TYPES', async () => {
  const client = await pool.connect();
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
         VALUES ($1, $2, 'not_a_real_event', 'actor', 'tool', $3, $4, $5, 'k1', clock_timestamp(), 1)`,
        [Number(head.seq_no) + 1, randomUUID(), 'a'.repeat(64), head.event_hash, 'c'.repeat(64)],
      ),
    ).rejects.toThrow();
    await client.query('ROLLBACK');
  } finally {
    client.release();
  }
});
