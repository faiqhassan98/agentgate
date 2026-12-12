/**
 * MED-1 Parity test: DB BEFORE UPDATE trigger state-transition table must
 * allow exactly the same (from, to) state pairs as the pure machine's
 * transition() function — no more, no fewer.
 *
 * Mutation: change any allowed pair in migration 013/014 trigger OR in
 * machine.ts → exactly the affected pair fails here.
 */
import { Pool } from 'pg';
import { randomUUID } from 'node:crypto';
import { resetAndMigrate } from './helpers/migrate';
import { adminSeed } from './helpers/adminSeed';
import { transition } from '../src/state-machine/machine';
import { ReasonCode } from '../src/errors/codes';
import type { State, Event, RunSnapshot } from '../src/state-machine/machine';

const url = process.env.DATABASE_URL ?? 'postgres://postgres:postgres@localhost:5432/agentgate_test';
const admin = new Pool({ connectionString: url });
// App role: same role the gateway uses so trigger fires as it would in production
const appPool = new Pool({ connectionString: url, options: '-c role=agentgate_app' });

beforeAll(async () => { await resetAndMigrate(admin); });
afterAll(async () => { await appPool.end(); await admin.end(); });

// ---------------------------------------------------------------------------
// All states
// ---------------------------------------------------------------------------

const ALL_STATES: State[] = [
  'proposed', 'pending_approval', 'approved', 'executing',
  'executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown',
];

// ---------------------------------------------------------------------------
// Derive allowed (from, to) pairs from the pure machine
// ---------------------------------------------------------------------------

// A representative RunSnapshot for each from-state.
// payload_hash 'aaa...' (64 chars) is used for correct-hash events.
const HASH_RIGHT = 'a'.repeat(64);
const HASH_WRONG = 'b'.repeat(64);
// PAST: expire/approve with expired TTL → triggers expiry
// FUTURE: approve with valid TTL → triggers approval
const NOW_PAST   = new Date(1); // epoch+1ms — always in the past
const NOW_FUTURE = new Date(Date.now() + 10 * 60 * 1000); // 10 min from now

function makeSnapshot(state: State): RunSnapshot {
  return {
    state,
    actorId: 'actor-seed',
    payloadHash: HASH_RIGHT,
    ttlExpiresAt: new Date(Date.now() + 5 * 60 * 1000), // 5 min from now
    approvedBy: null,
    autoAllowed: false,
  };
}

// Representative events covering every event type, including boundary cases
// that produce distinct next-states per the spec.
const REPRESENTATIVE_EVENTS: Event[] = [
  { type: 'policy_allow' },
  { type: 'policy_escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
  { type: 'policy_block',    reason: ReasonCode.BLOCKED_DESTRUCTIVE },
  // approve: correct hash, future TTL → approved from pending_approval
  { type: 'approve', approverId: 'approver-x', payloadHash: HASH_RIGHT, now: NOW_FUTURE },
  // approve: wrong hash, future TTL → rejected (hash mismatch)
  { type: 'approve', approverId: 'approver-x', payloadHash: HASH_WRONG, now: NOW_FUTURE },
  // approve: correct hash, past TTL → expired
  { type: 'approve', approverId: 'approver-x', payloadHash: HASH_RIGHT, now: NOW_PAST },
  { type: 'reject', approverId: 'approver-x' },
  // expire: now in the past so TTL check fires
  { type: 'expire', now: NOW_PAST },
  // start_execution: right hash → executing from approved
  { type: 'start_execution', payloadHash: HASH_RIGHT },
  // start_execution: wrong hash → failed from approved
  { type: 'start_execution', payloadHash: HASH_WRONG },
  { type: 'execution_succeeded' },
  { type: 'execution_failed', error: 'boom' },
  { type: 'mark_stale' },
  { type: 'catalog_mismatch' },
];

/** Build the set of (from→to) pairs the pure machine allows. */
function deriveAllowedPairs(): Set<string> {
  const pairs = new Set<string>();
  for (const from of ALL_STATES) {
    const snap = makeSnapshot(from);
    for (const ev of REPRESENTATIVE_EVENTS) {
      const result = transition(snap, ev);
      if (result.ok) {
        pairs.add(`${from}→${result.next.state}`);
      }
    }
  }
  return pairs;
}

const ALLOWED = deriveAllowedPairs();

// ---------------------------------------------------------------------------
// DB helpers
// ---------------------------------------------------------------------------

async function seedRowInState(state: State): Promise<string> {
  const id = randomUUID();
  await adminSeed(admin, `
    INSERT INTO action_runs
      (id, idempotency_key, correlation_id, tool_name, action_class, actor_id,
       payload_hash, current_state, risk_tier, ttl_expires_at)
    VALUES ($1, gen_random_uuid()::text, gen_random_uuid()::text,
            'parity_tool', 'write', 'actor-seed',
            $2, $3, 2, clock_timestamp() + interval '10 minutes')`,
    [id, HASH_RIGHT, state],
  );
  return id;
}

async function resetRowToState(id: string, state: State): Promise<void> {
  await adminSeed(admin,
    `UPDATE action_runs SET current_state = $1, approved_by = NULL, updated_at = clock_timestamp() WHERE id = $2`,
    [state, id],
  );
}

// Issue a state-transition UPDATE as agentgate_app (triggers are active).
// For pending_approval → approved, also sets approved_by.
async function attemptTransition(id: string, fromState: State, toState: State): Promise<{ rowCount: number }> {
  const setApprovedBy = (fromState === 'pending_approval' && toState === 'approved')
    ? ", approved_by = 'approver-x'" : '';
  const result = await appPool.query(
    `UPDATE action_runs
        SET current_state = $1, updated_at = clock_timestamp()${setApprovedBy}
      WHERE id = $2 AND current_state = $3`,
    [toState, id, fromState],
  );
  return { rowCount: result.rowCount ?? 0 };
}

// ---------------------------------------------------------------------------
// Parity test: compare ALL_STATES × ALL_STATES against machine + trigger
// ---------------------------------------------------------------------------

describe('Parity: DB trigger state transitions match pure machine (MED-1)', () => {
  // Create one persistent row per from-state, reset between attempts
  const rowIds: Partial<Record<State, string>> = {};

  beforeAll(async () => {
    for (const from of ALL_STATES) {
      rowIds[from] = await seedRowInState(from);
    }
  });

  for (const from of ALL_STATES) {
    for (const to of ALL_STATES) {
      // Skip no-op (from === to): the trigger intentionally allows no-op UPDATEs
      // (it only checks the transition table when old ≠ new). The machine has no
      // self-transition events, so there is nothing to compare here.
      if (from === to) continue;

      const pairKey = `${from}→${to}`;
      const machineAllows = ALLOWED.has(pairKey);

      it(`${pairKey}: machine ${machineAllows ? 'ALLOWS' : 'REJECTS'}, trigger must match`, async () => {
        const id = rowIds[from]!;

        if (machineAllows) {
          const { rowCount } = await attemptTransition(id, from, to);
          expect(rowCount).toBe(1);
          // Reset the row back to `from` for subsequent iterations (from other to-states)
          await resetRowToState(id, from);
        } else {
          await expect(attemptTransition(id, from, to)).rejects.toThrow();
        }
      });
    }
  }
});
