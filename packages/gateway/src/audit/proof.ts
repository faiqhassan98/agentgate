/**
 * Proof from the HMAC-chained audit log.
 *
 * Threat model: an attacker with the gateway's database login (agentgate_app)
 * but none of the keys (audit HMAC, payload, receipt). That role can insert,
 * update and delete action_runs rows and insert audit_events and quorum_votes
 * rows, so nothing those tables say is trusted on its own. What the attacker
 * cannot do is write an audit event with a valid HMAC: the HMAC covers the
 * event's seq_no, run id, type, actor, tool, payload hash, metadata (which
 * carries the run's correlation_id) and the previous event's hash. And they
 * can't change or delete an event (audit_events is append-only).
 *
 * So a run is authorised by its OWN events: each one's HMAC must be valid, and
 * together they must form a legal lifecycle that ends in the state the run row
 * claims. Neighbouring rows are checked too (the events right before and after,
 * and the chain head), but a problem there is only a security alert
 * (audit_neighbour_invalid), never a refusal: any role that can insert one junk
 * row next to a genuine approval could otherwise block that approval forever,
 * and a junk row can't make a genuine event say something else. verify-chain
 * still reports the junk row.
 *
 * Used by the executor (immediately before any connector call), receipt repair,
 * the approval paths (approve, reject, votes, Slack) and the read paths (agent
 * status, run result, approval screens, receipts, evidence export): one
 * implementation.
 */
import type { Pool, PoolClient } from 'pg';
import type { KeyRing } from '../config';
import { chainedEventFromRow, eventHashProblem, linkProblem, type ChainedEvent } from './chain';
import { ReasonCode } from '../errors/codes';
import { alertOnce, resetAuditAlerts_TEST_ONLY, UnverifiedAlerts } from './alerts';
import { SafeMessageError } from '../logging/safeError';
import type { State } from '../state-machine/machine';
import { forEachEvent, forEachEventAt, toLoc } from './eventReads';
import { boundedText, SIZE_LIMITS } from '../db/sizeLimits';

export type Queryable = Pool | PoolClient;

/** The check a proof failed. Each one is a reason not to act. */
export type ProofCheck =
  | 'event_hmac'           // a required event's own HMAC (or key ID / hash version) is wrong
  | 'decision'             // the decision event isn't an approval or an approver rejection
  | 'proposed_event'       // no single verified 'proposed' event, or the run row doesn't match it
  | 'correlation_id'       // an event's HMAC'd correlation_id differs from the run row's
  | 'tool_name'
  | 'payload_hash'
  | 'catalog_version'
  | 'payload_ciphertext'   // the stored ciphertext doesn't decrypt to the proposed payload
  | 'marker'               // no receipt marker (signing was off), and no operator backfill
  | 'ttl'
  | 'quorum_threshold'
  | 'quorum_votes'
  | 'self_approval'
  | 'approver_not_allowed'
  | 'lifecycle'            // the run's verified events don't form a legal lifecycle
  | 'not_authorised'       // the audit log doesn't put the run in the state the row claims
  | 'replay'               // the run was already claimed for execution once
  | 'legacy'               // the authorising events predate correlation binding (migration 026)
  | 'execution_window';    // the authorisation (approval or auto-allow) is older than EXECUTION_WINDOW_SECONDS

export class ProofRefusal extends Error {
  constructor(readonly check: ProofCheck, readonly detail: string) {
    super(`${check}: ${detail}`);
    this.name = 'ProofRefusal';
  }
}

export function refuse(check: ProofCheck, detail: string): never {
  throw new ProofRefusal(check, detail);
}

export type Proof<T> = { ok: true; value: T } | { ok: false; check: ProofCheck; detail: string };

/** Runs a proof; a ProofRefusal becomes { ok: false }. Any other error is rethrown. */
export async function attempt<T>(fn: () => Promise<T>): Promise<Proof<T>> {
  try {
    return { ok: true, value: await fn() };
  } catch (err) {
    if (err instanceof ProofRefusal) return { ok: false, check: err.check, detail: err.detail };
    throw err;
  }
}

// SELECT * from audit_events; chainedEventFromRow reads it.
export type EventRow = Parameters<typeof chainedEventFromRow>[0];

export function metaOf(e: ChainedEvent): Record<string, unknown> {
  return typeof e.metadata === 'object' && e.metadata !== null && !Array.isArray(e.metadata)
    ? e.metadata as Record<string, unknown> : {};
}

const iso = (d: Date | null): string | null => (d ? d.toISOString() : null);

// ── Alerts ───────────────────────────────────────────────────────────────────

/** Test-only: forget which rows were reported. */
export function resetProofAlerts_TEST_ONLY(): void { resetAuditAlerts_TEST_ONLY(); }

// ── Chain checks ─────────────────────────────────────────────────────────────

/** Where a proof runs: included in every alert it raises. */
export interface ProofSite { step: string; runId?: string }

/**
 * Verifies events with the chain's own code (src/audit/chain.ts). An event's
 * own HMAC decides whether it counts; its neighbours only raise alerts.
 */
export class ChainProof {
  private readonly checked = new Set<number>();
  /** Events this instance already found valid (verifiedEvents): keepValid doesn't hash them again. */
  private readonly proven = new WeakSet<ChainedEvent>();
  constructor(
    private readonly db: Queryable,
    private readonly keys: KeyRing<string>,
    private readonly site: ProofSite,
  ) {}

  /** For a caller that verified these events itself and kept reduced copies (without payloads): keepValid takes them as valid. */
  markVerified(events: readonly ChainedEvent[]): void {
    for (const e of events) this.proven.add(e);
  }

  /** True if the event's own HMAC (key ID, hash version) is valid. */
  valid(e: ChainedEvent): boolean {
    return eventHashProblem(e, this.keys) === null;
  }

  /** Refuses unless every event's own HMAC is valid. */
  require(events: ChainedEvent[]): void {
    for (const e of events) {
      const why = eventHashProblem(e, this.keys);
      if (why) refuse('event_hmac', `audit event #${e.seqNo}: ${why}`);
    }
  }

  /**
   * Keeps the events whose own HMAC is valid. Every other one is ignored (it
   * was not written by the gateway) and reported: the first few one by one
   * (audit_event_unverified), the rest as one count (UnverifiedAlerts).
   */
  keepValid(events: ChainedEvent[]): ChainedEvent[] {
    const out: ChainedEvent[] = [];
    const alerts = new UnverifiedAlerts(this.site.step, this.site.runId);
    for (const e of events) {
      const why = this.proven.has(e) ? null : eventHashProblem(e, this.keys);
      if (why === null) { out.push(e); continue; }
      alerts.add(e, why);
    }
    alerts.finish();
    return out;
  }

  /**
   * The events matching `where` (see forEachEvent) whose own HMAC is valid, in seq
   * order, reporting the others as keepValid does. Verified page by page: however
   * many unverified events match, and however large they are, only the verified ones
   * are kept. `keep` can reduce a verified event to what the caller needs.
   */
  async verifiedEvents(where: string, params: unknown[], keep: (e: ChainedEvent) => ChainedEvent = e => e): Promise<ChainedEvent[]> {
    const out: ChainedEvent[] = [];
    const alerts = new UnverifiedAlerts(this.site.step, this.site.runId);
    await forEachEvent<EventRow>(this.db, where, params, rows => {
      for (const r of rows) {
        const e = chainedEventFromRow(r);
        const why = eventHashProblem(e, this.keys);
        if (why !== null) { alerts.add(e, why); continue; }
        const kept = keep(e);
        this.proven.add(kept);
        out.push(kept);
      }
    });
    alerts.finish();
    return out;
  }

  /**
   * The events just before and after each event, and the chain head. Any problem
   * there is a security alert (audit_neighbour_invalid), not a refusal: the
   * events themselves were already proven by their own HMAC.
   */
  async neighbours(events: ChainedEvent[]): Promise<void> {
    const todo = events.filter(e => !this.checked.has(e.seqNo));
    if (todo.length === 0) return;
    const seqs = [...new Set(todo.flatMap(e => [e.seqNo - 1, e.seqNo + 1]).filter(n => n > 0))];
    // An append commits its event and the head together.
    // One statement, one snapshot for the head and where the neighbours are; the
    // neighbours themselves are loaded in bounded queries (src/audit/eventReads.ts).
    const { rows } = await this.db.query<{ head_seq: string; head_hash: string; seq_no: string | null; byte_size: string | null }>(
      `SELECT h.seq_no AS head_seq, h.event_hash AS head_hash, e.seq_no, e.byte_size
         FROM public.audit_chain_head h
         LEFT JOIN public.audit_events e ON e.seq_no = ANY($1::bigint[])
        WHERE h.id = 1`,
      [seqs],
    );
    const first = rows[0];
    if (!first) {
      this.alert(0, 0, 'audit_chain_head row is missing');
      return;
    }
    const head = { seqNo: Number(first.head_seq), eventHash: first.head_hash };
    // Only what the checks below need is kept of each neighbour (one can be junk of any size).
    interface Near { seqNo: number; eventHash: string; prevEventHash: string; problem: string | null }
    const near = new Map<number, Near>();
    const locs = rows.flatMap(r => (r.seq_no === null ? [] : [toLoc({ seq_no: r.seq_no, byte_size: r.byte_size })]));
    await forEachEventAt<EventRow>(this.db, locs, page => {
      for (const r of page) {
        const ev = chainedEventFromRow(r);
        near.set(ev.seqNo, { seqNo: ev.seqNo, eventHash: ev.eventHash, prevEventHash: ev.prevEventHash, problem: eventHashProblem(ev, this.keys) });
      }
    });

    for (const e of todo) {
      this.checked.add(e.seqNo);
      const before = e.seqNo === 1 ? null : near.get(e.seqNo - 1);
      if (before === undefined) {
        this.alert(e.seqNo - 1, e.seqNo, 'the event before it is missing');
      } else {
        const why = before ? before.problem : null;
        if (why) this.alert(before!.seqNo, e.seqNo, `the event before it: ${why}`);
        const link = linkProblem(before, e);
        if (link) this.alert(e.seqNo, e.seqNo, `link to the event before it: ${link}`);
      }
      const after = near.get(e.seqNo + 1);
      if (after) {
        const why = after.problem;
        if (why) this.alert(after.seqNo, e.seqNo, `the event after it: ${why}`);
        else if (linkProblem(e, after)) this.alert(after.seqNo, e.seqNo, 'the event after it does not link to it');
      } else if (head.seqNo !== e.seqNo || head.eventHash !== e.eventHash) {
        this.alert(e.seqNo, e.seqNo, 'no event follows it and the chain head does not point at it');
      }
    }
  }

  private alert(seqNo: number, nextTo: number, detail: string): void {
    alertOnce(`n:${seqNo}:${nextTo}:${detail}`, { step: 'audit_neighbour_invalid', site: this.site.step, runId: this.site.runId, seqNo, nextTo, detail },
      'audit chain damaged next to a verified event: run verify-chain. The verified event still counts.');
  }
}

// ── Correlation binding cutoff ───────────────────────────────────────────────

/**
 * The chain head's seq_no when migration 026 ran. Events after it carry the
 * run's correlation_id (and the proposal its TTL and quorum threshold) inside
 * their HMAC; events at or before it don't. Fails closed if the row is missing.
 */
export async function loadBindingCutoff(db: Queryable): Promise<number> {
  const { rows } = await db.query<{ seq_no: string }>('SELECT seq_no FROM public.audit_binding_cutoff WHERE id = 1');
  const v = rows[0]?.seq_no;
  if (v === undefined) throw new SafeMessageError('audit_binding_cutoff is missing: run migration 026');
  return Number(v);
}

/**
 * The run's verified events of the types a proof reads, in seq order. The
 * unverified ones naming it are reported and dropped page by page
 * (ChainProof.verifiedEvents): junk can't make a genuine run unprovable, or
 * loading it unbounded.
 */
export function loadRunEvents(chain: ChainProof, runId: string): Promise<ChainedEvent[]> {
  return chain.verifiedEvents('action_run_id = $1 AND event_type = ANY($2::text[])', [runId, PROOF_EVENT_TYPES]);
}

// ── Lifecycle ────────────────────────────────────────────────────────────────

/** Legal transitions. Must match machine.ts and the chk_action_runs_update trigger (tested). */
export const LIFECYCLE: Readonly<Record<State, readonly State[]>> = {
  proposed: ['pending_approval', 'executing', 'blocked'],
  pending_approval: ['approved', 'rejected', 'expired', 'failed'],
  approved: ['executing', 'failed'],
  executing: ['executed', 'failed', 'outcome_unknown'],
  outcome_unknown: ['executed', 'failed'],
  executed: [], failed: [], blocked: [], rejected: [], expired: [],
};

/** The audit event type that records a transition to each state. */
export const EVENT_FOR_STATE: Readonly<Record<State, string>> = {
  proposed: 'proposed', pending_approval: 'escalated', approved: 'approved', executing: 'executing',
  executed: 'executed', failed: 'failed', blocked: 'blocked', rejected: 'rejected', expired: 'expired',
  outcome_unknown: 'outcome_unknown',
};

const TRANSITION_TYPES: ReadonlySet<string> = new Set(Object.values(EVENT_FOR_STATE));

/**
 * The event types a run's proof reads (loadRunEvents; index audit_events_run_type_seq,
 * migration 028): its transitions, quorum votes, binding-hash strikes and execution
 * claims. The rest of a run's events (detail_viewed, evidence_exported,
 * receipt_write_failed, idempotency_mismatch, ...) prove nothing about it, and a run
 * can have any number of them, so they aren't loaded. Every check here applies to
 * every event of these types.
 */
export const PROOF_EVENT_TYPES: readonly string[] = [
  ...TRANSITION_TYPES, 'quorum_vote', 'approval_hash_mismatch', 'execution_claimed',
];

export interface LifecycleEvent { seqNo: number; eventType: string; metadata?: unknown }

export type Lifecycle<E extends LifecycleEvent> =
  | { ok: true; state: State; steps: E[] }
  | { ok: false; why: string };

const isState = (s: unknown): s is State => typeof s === 'string' && Object.hasOwn(LIFECYCLE, s);

/**
 * Pure: replays a run's (verified) events. The first transition event must be
 * the one 'proposed' event; each later one must go from the current state to a
 * legal next state, with the matching event type. Other event types (votes,
 * views, claims, ...) are skipped. Returns the final state and the steps.
 */
export function lifecycleOf<E extends LifecycleEvent>(events: readonly E[]): Lifecycle<E> {
  const sorted = [...events].sort((a, b) => a.seqNo - b.seqNo);
  const steps = sorted.filter(e => TRANSITION_TYPES.has(e.eventType));
  const first = steps[0];
  if (!first || first.eventType !== 'proposed') return { ok: false, why: 'the first transition event is not a proposal' };
  let state: State = 'proposed';
  for (const e of steps.slice(1)) {
    const m = (typeof e.metadata === 'object' && e.metadata !== null ? e.metadata : {}) as Record<string, unknown>;
    if (e.eventType === 'proposed') return { ok: false, why: `a second proposed event (#${e.seqNo})` };
    if (m['from'] !== state) return { ok: false, why: `event #${e.seqNo} goes from '${String(m['from'])}', the run was '${state}'` };
    const to = m['to'];
    if (!isState(to) || !LIFECYCLE[state].includes(to)) return { ok: false, why: `event #${e.seqNo}: illegal transition ${state} -> ${String(to)}` };
    if (EVENT_FOR_STATE[to] !== e.eventType) return { ok: false, why: `event #${e.seqNo} is a '${e.eventType}' event for a transition to '${to}'` };
    state = to;
  }
  return { ok: true, state, steps };
}

// ── Proposal ─────────────────────────────────────────────────────────────────

/** A run as the action_runs row describes it. Only a starting point: nothing here is trusted. */
export interface RunRow {
  id: string;
  correlation_id: string;
  actor_id: string;
  idempotency_key: string;
  tool_name: string;
  action_class: string;
  risk_tier: number;
  catalog_version: string | null;
  payload_hash: string;
  ttl_expires_at: Date | null;
  quorum_threshold: number;
}

/**
 * The RunRow columns of action_runs (optionally qualified by `alias`). catalog_version
 * is the one the login can make large (on rows it inserts): an oversized value reads
 * as OVERSIZED_TEXT, which never matches a proposal (migration 032).
 */
export function runRowColumns(alias = ''): string {
  const a = alias ? `${alias}.` : '';
  return ['id', 'correlation_id', 'actor_id', 'idempotency_key', 'tool_name', 'action_class', 'risk_tier']
    .map(c => `${a}${c}`)
    .concat(boundedText('catalog_version', SIZE_LIMITS.catalogVersionBytes, alias),
      `${a}payload_hash`, `${a}ttl_expires_at`, `${a}quorum_threshold`)
    .join(', ');
}

export const RUN_ROW_COLUMNS = runRowColumns();

/** What the proposed event proves about a run. */
export interface ProvenProposal {
  event: ChainedEvent;
  runId: string;
  correlationId: string;
  actorId: string;
  idempotencyKey: string;
  toolName: string;
  actionClass: string;
  riskTier: number;
  catalogVersion: string | null;
  payloadHash: string;
  /** From the event when bound (after the cutoff); from the row otherwise (legacy). */
  ttlExpiresAt: Date | null;
  quorumThreshold: number;
  /** The proposal predates correlation binding: correlation_id, TTL and quorum threshold are the row's, unproven. */
  legacy: boolean;
}

/**
 * Proves a run's proposal from its verified events (call keepValid first).
 * Everything the row says must match the one verified 'proposed' event.
 *
 * With `mismatches` (read paths and receipt repair: the chain wins), a row
 * field that differs from the event is recorded there instead of refused, and
 * the event's value is returned. The run's identity is always strict: the
 * event must be this run's (id), and name the row's correlation_id when bound
 * (otherwise the events belong to another run than the one asked for).
 */
export function proveProposal(row: RunRow, verified: readonly ChainedEvent[], cutoff: number, mismatches?: string[]): ProvenProposal {
  const proposals = verified.filter(e => e.eventType === 'proposed');
  if (proposals.length !== 1) refuse('proposed_event', `the run has ${proposals.length} verified proposed events`);
  const p = proposals[0]!;
  if (p.actionRunId !== row.id) refuse('proposed_event', 'the proposed event belongs to another run');
  const pm = metaOf(p);
  const differ = (check: ProofCheck, field: string, detail: string): void => {
    if (mismatches) mismatches.push(field);
    else refuse(check, detail);
  };
  if (row.actor_id !== p.actorId) differ('proposed_event', 'actor_id', 'the run row proposer differs from the proposed event');
  if (row.idempotency_key !== pm['idempotency_key']) differ('proposed_event', 'idempotency_key', 'the run row idempotency key differs from the proposed event');
  if (row.tool_name !== p.toolName) differ('tool_name', 'tool_name', 'the run row tool differs from the proposed event');
  if (row.payload_hash !== p.payloadHash) differ('payload_hash', 'payload_hash', 'the run row payload hash differs from the proposed event');
  if (pm['action_class'] !== undefined && pm['action_class'] !== row.action_class) differ('proposed_event', 'action_class', 'the run row action class differs from the proposed event');
  if (pm['risk_tier'] !== undefined && pm['risk_tier'] !== Number(row.risk_tier)) differ('proposed_event', 'risk_tier', 'the run row risk tier differs from the proposed event');
  const pcv = pm['catalog_version'];
  if (pcv !== undefined && typeof pcv !== 'string') refuse('catalog_version', 'the proposed event has an invalid catalog_version');
  const catalogVersion = pcv ?? null;
  if (row.catalog_version !== catalogVersion) differ('catalog_version', 'catalog_version', 'the run row catalog version differs from the proposed event');

  const bound = p.seqNo > cutoff;
  const cid = pm['correlation_id'];
  if (bound || cid !== undefined) {
    if (cid !== row.correlation_id) refuse('correlation_id', 'the run row correlation_id differs from the one in the proposed event');
  }
  let ttlExpiresAt = row.ttl_expires_at;
  let quorumThreshold = Number(row.quorum_threshold);
  if (bound) {
    const ttl = pm['ttl_expires_at'];
    const q = pm['quorum_threshold'];
    if (typeof ttl !== 'string' || Number.isNaN(Date.parse(ttl))) refuse('ttl', 'the proposed event has no TTL');
    if (typeof q !== 'number' || !Number.isInteger(q) || q < 1) refuse('quorum_threshold', 'the proposed event has no quorum threshold');
    if (iso(row.ttl_expires_at) !== new Date(ttl).toISOString()) differ('ttl', 'ttl_expires_at', 'the run row TTL differs from the proposed event');
    if (quorumThreshold !== q) differ('quorum_threshold', 'quorum_threshold', 'the run row quorum threshold differs from the proposed event');
    ttlExpiresAt = new Date(ttl);
    quorumThreshold = q;
  }
  const ac = pm['action_class'];
  const rt = pm['risk_tier'];
  return {
    event: p, runId: row.id, correlationId: row.correlation_id, actorId: p.actorId,
    idempotencyKey: String(pm['idempotency_key']), toolName: p.toolName,
    actionClass: typeof ac === 'string' ? ac : row.action_class,
    riskTier: typeof rt === 'number' ? rt : Number(row.risk_tier),
    catalogVersion, payloadHash: p.payloadHash,
    ttlExpiresAt, quorumThreshold, legacy: !bound,
  };
}

/** Every verified event of the run made after the cutoff must name the row's correlation_id. */
export function requireCorrelation(verified: readonly ChainedEvent[], correlationId: string, cutoff: number): void {
  for (const e of verified) {
    if (e.seqNo <= cutoff) continue;
    if (metaOf(e)['correlation_id'] !== correlationId) {
      refuse('correlation_id', `audit event #${e.seqNo} names another correlation_id than the run row`);
    }
  }
}

// ── What a run is, by its chain (read paths) ─────────────────────────────────

/** A run row as read paths load it. */
export interface ViewRow extends RunRow { current_state: string; approved_by: string | null }

export function viewRowColumns(alias = ''): string {
  const a = alias ? `${alias}.` : '';
  return `${runRowColumns(alias)}, ${a}current_state, ${a}approved_by`;
}

export const VIEW_ROW_COLUMNS = viewRowColumns();

/** A run as its verified events describe it. Every field here is proven; the row is only the index. */
export interface RunView {
  proposal: ProvenProposal;
  verified: ChainedEvent[];
  /** The state the verified lifecycle ends in. */
  state: State;
  /** The verified transition events, in order (first: proposed). */
  steps: ChainedEvent[];
  /** The last transition: its metadata.reason is the run's reason code. */
  last: ChainedEvent;
  /** The approval step, if the run was approved. */
  approved: ChainedEvent | null;
  /** The rejection step, if any (by an approver, or the third binding-hash mismatch). */
  rejected: ChainedEvent | null;
  /** The human decision: the approval, or a rejection by an approver (REJECTED_BY_APPROVER). */
  decision: ChainedEvent | null;
  /**
   * Verified quorum votes cast while the run was pending (before the decision,
   * if any): one per approver (the first), for the proposed payload, never the proposer.
   */
  votes: ChainedEvent[];
  /** Verified binding-hash mismatch strikes while the run was pending. */
  strikes: ChainedEvent[];
  /** Row fields that differ from the chain. The chain wins; report with reportRowMismatch. */
  mismatches: string[];
}

/**
 * The run as its verified events describe it (call with every event of the
 * run, e.g. loadRunEvents). Refuses when the run can't be proven at all: no
 * single verified proposal of this run, an event for another correlation_id,
 * or verified events that don't form a legal lifecycle. Pure apart from
 * alerts about unverified events (the chain's own neighbours aren't checked
 * here: read paths only report).
 */
export function viewRun(chain: ChainProof, row: ViewRow, all: readonly ChainedEvent[], cutoff: number): RunView {
  const verified = chain.keepValid([...all]);
  const mismatches: string[] = [];
  const proposal = proveProposal(row, verified, cutoff, mismatches);
  requireCorrelation(verified, row.correlation_id, cutoff);
  const life = lifecycleOf(verified);
  if (!life.ok) refuse('lifecycle', life.why);
  if (row.current_state !== life.state) mismatches.push('current_state');

  const approved = life.steps.find(e => e.eventType === 'approved') ?? null;
  const rejected = life.steps.find(e => e.eventType === 'rejected') ?? null;
  const decision = approved
    ?? (rejected && metaOf(rejected)['reason'] === ReasonCode.REJECTED_BY_APPROVER ? rejected : null);
  if ((row.approved_by ?? null) !== (approved?.actorId ?? null)) mismatches.push('approved_by');

  const escalated = life.steps.find(e => e.eventType === 'escalated');
  const end = (approved ?? rejected ?? life.steps.find(e => e.eventType === 'expired' || e.eventType === 'failed'))?.seqNo ?? Infinity;
  const pending = (e: ChainedEvent) => escalated !== undefined && e.seqNo > escalated.seqNo && e.seqNo < end;
  const votes: ChainedEvent[] = [];
  for (const v of verified) {
    if (v.eventType !== 'quorum_vote' || !pending(v)) continue;
    if (metaOf(v)['approver_id'] !== v.actorId || v.payloadHash !== proposal.payloadHash || v.actorId === proposal.actorId) continue;
    if (votes.some(x => x.actorId === v.actorId)) continue;
    votes.push(v);
  }
  // The approval that completed a quorum is the last vote's approver's: it counts as a vote too
  // only through its quorum_vote event, which comes before it.
  const strikes = verified.filter(e => e.eventType === 'approval_hash_mismatch' && pending(e));

  return {
    proposal, verified, state: life.state, steps: life.steps, last: life.steps[life.steps.length - 1]!,
    approved, rejected, decision, votes, strikes, mismatches,
  };
}

/** Loads a run's events and the cutoff, and views it. Refusals become { ok: false }. */
export async function loadRunView(db: Queryable, keys: KeyRing<string>, row: ViewRow, site: string): Promise<Proof<RunView>> {
  const chain = new ChainProof(db, keys, { step: site, runId: row.id });
  const [cutoff, all] = await Promise.all([loadBindingCutoff(db), loadRunEvents(chain, row.id)]);
  return attempt(async () => viewRun(chain, row, all, cutoff));
}

/**
 * Security alerts for read paths: the run row disagrees with its chain (the
 * chain's values are used), or the run can't be proven (nothing is served for it).
 */
export function reportRowMismatch(site: string, row: { id: string; correlation_id: string }, fields: readonly string[]): void {
  if (fields.length === 0) return;
  alertOnce(`m:${row.id}:${fields.join(',')}`, {
    step: 'run_row_mismatch', site, runId: row.id, correlationId: row.correlation_id, fields: [...fields],
  }, 'the run row differs from its HMAC-verified audit events; the audit events are used (the row was changed outside the gateway)');
}

export function reportUnproven(site: string, row: { id: string; correlation_id: string }, check: ProofCheck, detail: string): void {
  alertOnce(`p:${row.id}:${check}`, {
    step: 'run_unproven', site, runId: row.id, correlationId: row.correlation_id, check, detail,
  }, 'a run could not be proven from its HMAC-verified audit events; it is not served or acted on (AUDIT_PROOF_FAILED)');
}

// ── Approvals ────────────────────────────────────────────────────────────────

/** Who may approve. */
export interface ApproverPolicy {
  identityMode: 'env' | 'db';
  /** env mode: the one approver identity. */
  approverId: string;
}

/** A genuine decision can be stamped a moment after the TTL check that allowed it. */
export const TTL_SLACK_MS = 60_000;

/** What a verified decision proves. */
export interface ProvenDecision {
  decision: 'approved' | 'rejected';
  event: ChainedEvent;
  /** The decision event's actor: the approver (quorum: the one who completed it). */
  approverId: string;
  /** Quorum runs only: every approver, in vote (seq) order. */
  approverIds: string[];
}

/**
 * Proves one decision event of a proven proposal:
 *  - an approval from pending_approval, or a rejection for REJECTED_BY_APPROVER (decision);
 *  - same tool and payload hash as the proposal (tool_name, payload_hash);
 *  - the run's correlation_id, when bound (correlation_id);
 *  - recorded before the TTL ran out (ttl);
 *  - quorum: the verified quorum_vote events, distinct, for this payload,
 *    before the decision, reach the threshold, end with the completing approver;
 *    no votes on a single-approver run (quorum_votes);
 *  - every approver is not the proposer (self_approval) and was allowed to
 *    approve when they acted (approver_not_allowed).
 * The quorum_votes table is not used: a row there proves nothing.
 */
export async function proveDecisionEvent(
  db: Queryable, chain: ChainProof, policy: ApproverPolicy,
  proposal: ProvenProposal, verified: readonly ChainedEvent[], d: ChainedEvent, cutoff: number,
  opts: { stillActive?: boolean } = {},
): Promise<ProvenDecision> {
  if (d.actionRunId !== proposal.runId) refuse('decision', `audit event #${d.seqNo} belongs to another run`);
  const dm = metaOf(d);
  if (d.eventType === 'approved') {
    if (dm['from'] !== 'pending_approval' || dm['to'] !== 'approved') refuse('decision', `audit event #${d.seqNo} is not an approval of a pending run`);
  } else if (d.eventType === 'rejected') {
    if (dm['to'] !== 'rejected' || dm['reason'] !== ReasonCode.REJECTED_BY_APPROVER) refuse('decision', `audit event #${d.seqNo} is not a rejection by an approver`);
  } else {
    refuse('decision', `audit event #${d.seqNo} is a '${d.eventType}' event`);
  }
  if (d.seqNo <= proposal.event.seqNo) refuse('proposed_event', 'the proposed event comes after the decision');
  if (d.toolName !== proposal.toolName) refuse('tool_name', 'the decision event names another tool than the proposal');
  if (d.payloadHash !== proposal.payloadHash) refuse('payload_hash', 'the decision event names another payload hash than the proposal');
  if (d.seqNo > cutoff && dm['correlation_id'] !== proposal.correlationId) refuse('correlation_id', 'the decision event names another correlation_id than the run');
  if (proposal.ttlExpiresAt && Date.parse(d.createdAt) > proposal.ttlExpiresAt.getTime() + TTL_SLACK_MS) {
    refuse('ttl', 'the decision was recorded after the run expired');
  }

  const threshold = proposal.quorumThreshold;
  const votes = verified.filter(e => e.eventType === 'quorum_vote' && e.seqNo < d.seqNo);
  const voters = votes.map(v => v.actorId);
  if (votes.some(v => metaOf(v)['approver_id'] !== v.actorId || v.payloadHash !== proposal.payloadHash)) {
    refuse('quorum_votes', 'a vote event names another approver or another payload');
  }
  if (new Set(voters).size !== voters.length) refuse('quorum_votes', 'an approver voted twice');
  if (threshold <= 1 && voters.length > 0) refuse('quorum_votes', 'votes on a single-approver run');
  const decision = d.eventType as 'approved' | 'rejected';
  if (threshold > 1 && decision === 'approved') {
    if (voters.length < threshold) refuse('quorum_votes', `${voters.length} verified votes, ${threshold} needed`);
    if (voters[voters.length - 1] !== d.actorId) refuse('quorum_votes', 'the approval is not by the approver who cast the last vote');
  }

  const acts = [...votes.map(v => ({ id: v.actorId, seqNo: v.seqNo })), { id: d.actorId, seqNo: d.seqNo }];
  for (const a of acts) if (a.id === proposal.actorId) refuse('self_approval', `approver '${a.id}' proposed this run`);
  await checkApproversAllowed(db, chain, policy, acts, opts);
  await chain.neighbours([proposal.event, ...votes, d]);
  return { decision, event: d, approverId: d.actorId, approverIds: voters };
}

/**
 * env mode: the configured approver. db mode: a verified identity_created event
 * with role approver before the act, no verified identity_disabled before it,
 * and the identities row (read-only for the gateway role) with role approver.
 */
export async function checkApproversAllowed(
  db: Queryable, chain: ChainProof, policy: ApproverPolicy, acts: Array<{ id: string; seqNo: number }>,
  /** Executor: also refuse an approver disabled at any time since (verified event, or the identities row). */
  opts: { stillActive?: boolean } = {},
): Promise<void> {
  if (policy.identityMode === 'env') {
    for (const a of acts) {
      if (a.id !== policy.approverId) refuse('approver_not_allowed', `'${a.id}' is not the configured approver`);
    }
    return;
  }
  const ids = [...new Set(acts.map(a => a.id))];
  const { rows: idRows } = await db.query<{ id: string; role: string; disabled: boolean }>(
    'SELECT id, role, (disabled_at IS NOT NULL) AS disabled FROM public.identities WHERE id = ANY($1::text[])', [ids]);
  const idEvents = await chain.verifiedEvents(
    `action_run_id IS NULL AND event_type IN ('identity_created', 'identity_disabled')
        AND metadata->>'identity_id' = ANY($1::text[])`, [ids]);
  for (const a of acts) {
    const row = idRows.find(r => r.id === a.id);
    const created = idEvents.find(e => e.eventType === 'identity_created' && e.seqNo < a.seqNo
      && metaOf(e)['identity_id'] === a.id && metaOf(e)['role'] === 'approver');
    const disabled = idEvents.some(e => e.eventType === 'identity_disabled' && e.seqNo < a.seqNo
      && metaOf(e)['identity_id'] === a.id);
    if (!row || row.role !== 'approver' || !created || disabled) {
      refuse('approver_not_allowed', `'${a.id}' was not an active approver identity at audit event #${a.seqNo}`);
    }
    if (opts.stillActive) {
      // The identities row is read-only for the gateway's roles: when it says disabled, it is.
      const since = idEvents.find(e => e.eventType === 'identity_disabled' && metaOf(e)['identity_id'] === a.id);
      if (row.disabled || since) {
        refuse('approver_not_allowed', `approver '${a.id}' has been disabled since approving${since ? ` (audit event #${since.seqNo})` : ''}`);
      }
    }
    await chain.neighbours([created]);
  }
}

// ── Execution ────────────────────────────────────────────────────────────────

/** How a run was authorised to execute. */
export type Authorisation =
  | { kind: 'approval'; decision: ProvenDecision }
  | { kind: 'auto_allow'; event: ChainedEvent };

export interface ProvenExecution {
  proposal: ProvenProposal;
  authorisation: Authorisation;
  /** The seq_no of the event that authorised execution (approval or policy auto-allow). */
  authorisedBySeq: number;
}

/**
 * Proves, immediately before a connector call, that this exact run may be
 * executed now. Call inside the claim transaction, with the run row locked, on
 * that transaction's client. The run row is `row` (already locked);
 * `rowState` is its current_state ('approved' or 'executing').
 *
 *  1. No verified execution_claimed event exists for the run (replay). Unverified
 *     ones (junk the database login inserted) are reported and ignored.
 *  2. The proposal is proven and bound (proposed_event, ..., legacy).
 *  3. The verified events form a legal lifecycle ending in rowState (lifecycle, not_authorised).
 *  4. Every bound event names the row's correlation_id (correlation_id).
 *  5. approved: the approval is a proven decision (see proveDecisionEvent), made
 *     after the cutoff, by the approver the row names, every approver still
 *     active (db mode: no identity_disabled since, approver_not_allowed).
 *     executing: the transition came straight from the proposal, by policy, with
 *     every verdict 'allow' (not_authorised).
 *  6. The authorising event (approval or auto-allow) is younger than the
 *     execution window, by DB time against its HMAC'd created_at (execution_window).
 */
export async function proveExecution(
  client: PoolClient,
  keys: KeyRing<string>,
  policy: ApproverPolicy & { executionWindowSecs: number },
  row: RunRow & { approved_by: string | null },
  rowState: 'approved' | 'executing',
  dbNow: Date,
): Promise<ProvenExecution> {
  const chain = new ChainProof(client, keys, { step: 'executor', runId: row.id });
  const cutoff = await loadBindingCutoff(client);
  // A claim counts only if it verifies: the login can insert execution_claimed rows (each with
  // its own claim_tag, migration 028), and one must not stop the run's genuine execution.
  // loadRunEvents reports those (audit_event_unverified).
  const verified = await loadRunEvents(chain, row.id);
  const claims = verified.filter(e => e.eventType === 'execution_claimed');
  if (claims.length > 0) refuse('replay', `the run was already claimed for execution (audit event #${claims[0]!.seqNo})`);

  const proposal = proveProposal(row, verified, cutoff);
  if (proposal.legacy) refuse('legacy', 'the proposal predates correlation binding (migration 026)');

  const life = lifecycleOf(verified);
  if (!life.ok) refuse('lifecycle', life.why);
  if (life.state !== rowState) refuse('not_authorised', `the audit log puts the run in '${life.state}', the run row says '${rowState}'`);
  requireCorrelation(verified, row.correlation_id, cutoff);

  const last = life.steps[life.steps.length - 1]!;
  if (last.seqNo <= cutoff) refuse('legacy', `the authorising event #${last.seqNo} predates correlation binding (migration 026)`);

  const checkWindow = (what: string): void => {
    const ageMs = dbNow.getTime() - Date.parse(last.createdAt);
    if (ageMs > policy.executionWindowSecs * 1000) {
      refuse('execution_window', `the ${what} (audit event #${last.seqNo}) is ${Math.round(ageMs / 1000)}s old; the window is ${policy.executionWindowSecs}s`);
    }
  };

  if (rowState === 'approved') {
    const decision = await proveDecisionEvent(client, chain, policy, proposal, verified, last, cutoff, { stillActive: true });
    if (decision.decision !== 'approved') refuse('not_authorised', 'the last decision is not an approval');
    if (row.approved_by !== decision.approverId) refuse('decision', 'the run row names another approver than the approval event');
    checkWindow('approval');
    return { proposal, authorisation: { kind: 'approval', decision }, authorisedBySeq: last.seqNo };
  }

  // executing, unclaimed: only a policy auto-allow straight from the proposal.
  const m = metaOf(last);
  const verdicts = m['policy'];
  if (last.eventType !== 'executing' || m['from'] !== 'proposed') refuse('not_authorised', 'the run did not go to executing straight from its proposal');
  if (last.actorId !== proposal.actorId) refuse('not_authorised', 'the auto-allow event names another actor than the proposal');
  if (last.toolName !== proposal.toolName || last.payloadHash !== proposal.payloadHash) refuse('payload_hash', 'the auto-allow event names another tool or payload than the proposal');
  if (!Array.isArray(verdicts) || verdicts.length === 0
      || !verdicts.every(v => typeof v === 'object' && v !== null && (v as Record<string, unknown>)['outcome'] === 'allow')) {
    refuse('not_authorised', 'the auto-allow event does not record an all-allow policy verdict');
  }
  checkWindow('auto-allow');
  await chain.neighbours([proposal.event, last]);
  return { proposal, authorisation: { kind: 'auto_allow', event: last }, authorisedBySeq: last.seqNo };
}
