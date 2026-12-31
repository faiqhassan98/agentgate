/**
 * The run index: the genuine runs in a working state, kept in memory by each
 * gateway instance, so the paths that look for work find it whatever junk rows
 * the database login (agentgate_app) writes. Before it they walked
 * action_runs and checked each row's proposal, at most WALK_MAX (200,000) rows
 * per walk, so enough junk rows hid every genuine run.
 *
 * Served from it: the executor, the three sweeper jobs (expiry, never claimed,
 * stale executing) and GET /runs?state=pending_approval and ?state=outcome_unknown.
 * History (every other list) keeps the walk.
 *
 * Only a hint. Every path selects runs in SQL by the row's current_state and its
 * filters (among the ids the hints point to), and proves each run in full before
 * acting (src/audit/proof.ts). A run whose row the login moved is handled by its
 * row state, as before, once a row read has seen the move (refresh, every
 * RUN_INDEX_REFRESH_MS).
 *
 * Entries (src/runIndex/store.ts):
 *  - built at startup: the chain head is read first, then every row in a working
 *    state whose first proposed event verifies (src/audit/proposals.ts);
 *  - followed: audit events after the head, by seq_no, in bounded batches (seq
 *    span and bytes: src/audit/eventReads.ts); a verified 'proposed' event adds
 *    its run (if genuine), other verified state changes update the hints, verified
 *    finishing events remove the run (src/runIndex/classify.ts);
 *  - this instance's own events apply as soon as they are stored (localEvents.ts);
 *  - refreshed: every RUN_INDEX_REFRESH_MS the rows of all entries are read again
 *    (states, claim, times), in bounded queries, one pass at a time;
 *  - reconciled: a slow pass over the working rows adds genuine runs it lacks (a
 *    finished run the login moved back), and an entry is removed only when its row
 *    no longer exists or a verified finishing event for it exists, never because
 *    of its row's state;
 *  - rewind: each follow step compares the stored hash at the watermark (and the
 *    head); a restored, earlier database is rebuilt from its rows, the entries
 *    already held being kept meanwhile (they are only hints).
 *
 * Until the first build is done the paths also walk as before (the ids found so
 * far plus the walk), and say the list may be incomplete. Over
 * RUN_INDEX_WARN_ENTRIES it warns and drops nothing.
 */
import { performance } from 'node:perf_hooks';
import type { Pool } from 'pg';
import type { KeyRing } from '../config';
import { orderedScan } from '../db/orderedScan';
import { logger } from '../logger';
import { chainedEventFromRow, eventHashProblem, type ChainedEvent } from '../audit/chain';
import { checkProposals, newCheckTiming, processVerdicts, type CheckTiming, type ProposalVerdicts } from '../audit/proposals';
import { forEachEvent, forEachEventAt, toLoc } from '../audit/eventReads';
import type { EventRow } from '../audit/proof';
import { FINISHING_TYPES, indexActionFor, STATE_CHANGING_TYPES } from './classify';
import { applyFollowed, IndexStore, type FollowedEvent, type RowHint } from './store';
import { setLocalEventSink } from './localEvents';

export type IndexState = 'building' | 'rebuilding' | 'ready';

/** The states the index holds runs in (finished runs leave it). */
export const WORKING_STATES = ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown'] as const;

export interface RunIndexOptions {
  keys: KeyRing<string>;
  /** RUN_INDEX_WARN_ENTRIES. */
  warnEntries: number;
  /** RUN_INDEX_REFRESH_MS. */
  refreshMs: number;
  /** Seqs per follow step. */
  followSpan?: number;
  followIntervalMs?: number;
  /** Most time one background follow round takes before yielding. */
  followBudgetMs?: number;
  reconcileIntervalMs?: number;
  /** Rows per reconcile step, and per build step. */
  scanBatch?: number;
  /** Test hook: delay before each build step (ms). */
  buildStepDelayMs?: number;
  /** Test hook: the proposal verdict cache (default: the process's, shared with every path). */
  verdicts?: ProposalVerdicts;
}

/** What the last build or rebuild took (also logged as run_index_built). Milliseconds unless named otherwise. */
export interface BuildTiming {
  mode: 'building' | 'rebuilding';
  duration_ms: number;
  rows_read: number;
  genuine_added: number;
  /** Reading working rows from action_runs, batch by batch. */
  row_scan_ms: number;
  /** Checking those rows' proposals (all of the next four, plus the verdict cache). */
  proposal_check_ms: number;
  runs_checked: number;
  event_locate_ms: number;
  events_located: number;
  event_load_ms: number;
  events_loaded: number;
  event_verify_ms: number;
}

export interface RunIndexStatus {
  state: IndexState;
  entries: number;
  /** Events between the follower's watermark and the chain head at the last look (null: not known yet). */
  behindEvents: number | null;
  /** The follower may be behind the chain head: events known to be waiting, or it hasn't reached the head lately (e.g. its reads fail). */
  behind: boolean;
  refresh: { ok: boolean; failures: number; lastOkMsAgo: number | null; lastError: string | null };
  overLimit: boolean;
  reconcileCycles: number;
  /** Hints can be relied on for exact counts: built, caught up, refreshed lately, no refresh failure. */
  fresh: boolean;
}

const ROW_CHUNK = 1000;
/** A local event not stored within this long was rolled back (or the database went away). */
const LOCAL_PENDING_MS = 60_000;
const NIL_UUID = '00000000-0000-0000-0000-000000000000';

const usCol = (c: string) => `CASE WHEN isfinite(${c}) THEN (extract(epoch FROM ${c}) * 1000000)::bigint END`;
/** A row as the hints read it (times in microseconds, exact). */
export const ROW_HINT_COLUMNS = `id, current_state, execution_claimed_at IS NOT NULL AS claimed,
  ${usCol('created_at')} AS created_us, ${usCol('updated_at')} AS updated_us, ${usCol('ttl_expires_at')} AS ttl_us`;

interface HintRow { id: string; current_state: string; claimed: boolean; created_us: string | null; updated_us: string | null; ttl_us: string | null }
const num = (v: string | null): number | null => (v === null ? null : Number(v));
export function rowHint(r: HintRow): RowHint {
  return { state: r.current_state, claimed: r.claimed, createdUs: num(r.created_us), updatedUs: num(r.updated_us), ttlUs: num(r.ttl_us) };
}

/** The chain head's seq_no. Anything else throws: following from a seq that compares with nothing would never end. */
function headSeq(v: string): number {
  const n = Number(v);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('audit_chain_head.seq_no is not a sequence number');
  return n;
}

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

export class RunIndex {
  readonly store: IndexStore;
  private state: IndexState = 'building';
  private watermark: { seq: number; hash: string } | null = null;
  private lastHead: number | null = null;
  private caughtUpAt = -Infinity;
  private pendingLocal: Array<{ e: ChainedEvent; at: number }> = [];
  private followChain: Promise<unknown> = Promise.resolve();
  private localChain: Promise<unknown> = Promise.resolve();
  /** Timed passes in progress (follow, refresh, reconcile): stop() waits for them. */
  private readonly passes = new Set<Promise<unknown>>();
  private refreshing = false;
  private refreshState = { ok: true, failures: 0, lastOkAt: null as number | null, lastError: null as string | null };
  private reconciling = false;
  private reconcileCursor = { state: 0, after: NIL_UUID };
  private finishOffset = 0;
  private reconcileCycles = 0;
  private overLimit = false;
  private stopped = false;
  private building: Promise<void> | null = null;
  private timers: Array<ReturnType<typeof setInterval>> = [];
  private readonly o: Required<Omit<RunIndexOptions, 'verdicts'>>;
  private readonly verdicts: ProposalVerdicts;
  private lastBuildTiming: BuildTiming | null = null;

  constructor(private readonly pool: Pool, opts: RunIndexOptions) {
    this.o = {
      followSpan: 20_000, followIntervalMs: 250, followBudgetMs: 400, reconcileIntervalMs: 1000, scanBatch: 2000,
      buildStepDelayMs: 0, ...opts,
    };
    this.verdicts = opts.verdicts ?? processVerdicts;
    this.store = new IndexStore({
      warnEntries: opts.warnEntries,
      onOverLimit: (size) => {
        this.overLimit = true;
        logger.warn({ step: 'run_index_over_limit', entries: size, limit: opts.warnEntries },
          'run index: more entries than RUN_INDEX_WARN_ENTRIES (none is dropped): genuine runs are piling up in working states');
      },
    });
  }

  /** Starts the build, then following, refreshing and reconciling. Also takes this instance's own events. */
  start(): void {
    setLocalEventSink(events => this.noteLocal(events));
    this.building = this.scan('building').catch((err: unknown) => {
      logger.error({ step: 'run_index_build', err }, 'run index: build failed; the paths keep walking; retrying');
      this.retryBuild();
    });
    const every = (ms: number, fn: () => Promise<unknown>) => {
      const t = setInterval(() => {
        if (this.stopped) return;
        const p: Promise<unknown> = fn().catch(() => undefined).finally(() => this.passes.delete(p));
        this.passes.add(p);
      }, ms);
      t.unref?.();
      this.timers.push(t);
    };
    every(this.o.followIntervalMs, () => this.catchUp(this.o.followBudgetMs));
    every(this.o.refreshMs, () => this.refresh());
    every(this.o.reconcileIntervalMs, () => this.reconcileStep());
  }

  private retryBuild(): void {
    if (this.stopped) return;
    const t = setTimeout(() => {
      this.building = this.scan(this.state === 'building' ? 'building' : 'rebuilding').catch((err: unknown) => {
        logger.error({ step: 'run_index_build', err }, 'run index: build failed; retrying');
        this.retryBuild();
      });
    }, 5000);
    t.unref?.();
  }

  /** Ends the timers and waits for what is running: afterwards the index sends no more queries. */
  async stop(): Promise<void> {
    this.stopped = true;
    for (const t of this.timers) clearInterval(t);
    this.timers = [];
    setLocalEventSink(null);
    await Promise.allSettled([this.building, this.followChain, this.localChain, ...this.passes]);
  }

  /** The first build has not finished: paths also walk, and lists may be incomplete. */
  get firstBuild(): boolean { return this.state === 'building'; }
  get indexState(): IndexState { return this.state; }
  /** The last build's timing (null until one finished). */
  get lastBuild(): BuildTiming | null { return this.lastBuildTiming; }

  /**
   * The entries (every one a genuine run), the last event followed and whether the
   * index is built, at one moment (synchronous). For the hidden count (hidden.ts).
   */
  capture(): { entries: Set<string>; watermark: { seq: number; hash: string } | null; built: boolean } {
    return { entries: new Set(this.store.ids()), watermark: this.watermark, built: this.state === 'ready' };
  }

  status(): RunIndexStatus {
    const now = performance.now();
    const behind = this.lastHead === null || this.watermark === null ? null : Math.max(0, this.lastHead - this.watermark.seq);
    const lastOkMsAgo = this.refreshState.lastOkAt === null ? null : Math.round(now - this.refreshState.lastOkAt);
    const caughtUp = behind === 0 && now - this.caughtUpAt < Math.max(2000, this.o.followIntervalMs * 4);
    const fresh = this.state === 'ready' && caughtUp
      && this.refreshState.ok && lastOkMsAgo !== null && lastOkMsAgo <= this.o.refreshMs * 2 + 1000;
    return {
      state: this.state, entries: this.store.size, behindEvents: behind, behind: !caughtUp,
      refresh: { ok: this.refreshState.ok, failures: this.refreshState.failures, lastOkMsAgo, lastError: this.refreshState.lastError },
      overLimit: this.overLimit, reconcileCycles: this.reconcileCycles, fresh,
    };
  }

  // ── Build ───────────────────────────────────────────────────────────────────

  private async readHead(): Promise<{ seq: number; hash: string }> {
    const { rows } = await this.pool.query<{ seq_no: string; event_hash: string }>(
      'SELECT seq_no, event_hash FROM public.audit_chain_head WHERE id = 1');
    if (!rows[0]) throw new Error('audit_chain_head is missing');
    return { seq: headSeq(rows[0].seq_no), hash: rows[0].event_hash };
  }

  /**
   * Reads the chain head, then every working row (by state, in id order), adding
   * the genuine ones; then the follower starts at that head. A rebuild keeps the
   * entries already held (hints) and adds what the database holds now.
   */
  private async scan(mode: 'building' | 'rebuilding'): Promise<void> {
    const t0 = performance.now();
    this.state = mode;
    const head = await this.readHead();
    let rows = 0;
    let added = 0;
    const timing = { rowScanMs: 0, proofMs: 0, check: newCheckTiming() };
    for (const st of WORKING_STATES) {
      for (let after = NIL_UUID; ;) {
        if (this.stopped) return;
        if (this.o.buildStepDelayMs > 0) await sleep(this.o.buildStepDelayMs);
        const batch = await this.scanStep(st, after, timing);
        rows += batch.rows;
        added += batch.added;
        if (batch.last === null) break;
        after = batch.last;
      }
    }
    // The follower starts from the head read first (events after it may repeat rows already read: harmless).
    await this.withFollow(async () => { this.watermark = head; this.lastHead = head.seq; });
    this.refreshState.lastOkAt = performance.now(); // every row was just read
    this.state = 'ready';
    const r1 = (ms: number) => Math.round(ms * 10) / 10;
    this.lastBuildTiming = {
      mode, duration_ms: r1(performance.now() - t0), rows_read: rows, genuine_added: added,
      row_scan_ms: r1(timing.rowScanMs), proposal_check_ms: r1(timing.proofMs), runs_checked: timing.check.checked,
      event_locate_ms: r1(timing.check.locateMs), events_located: timing.check.located,
      event_load_ms: r1(timing.check.loadMs), events_loaded: timing.check.loaded, event_verify_ms: r1(timing.check.verifyMs),
    };
    logger.info({ step: 'run_index_built', ...this.lastBuildTiming, entries: this.store.size, head_seq: head.seq }, 'run index built');
    await this.catchUp(this.o.followBudgetMs);
  }

  /** One batch of working rows in `state` after `after`: adds the genuine ones. last: null at the end. */
  private async scanStep(state: string, after: string, timing?: { rowScanMs: number; proofMs: number; check: CheckTiming }): Promise<{ rows: number; added: number; last: string | null }> {
    const readStamp = this.store.nextStamp();
    let t0 = performance.now();
    const { rows } = await orderedScan<HintRow & { correlation_id: string }>(this.pool,
      `SELECT ${ROW_HINT_COLUMNS}, correlation_id FROM action_runs
        WHERE current_state = $2 AND id > $1::uuid ORDER BY id LIMIT ${this.o.scanBatch}`, [after, state]);
    if (timing) timing.rowScanMs += performance.now() - t0;
    if (rows.length === 0) return { rows: 0, added: 0, last: null };
    t0 = performance.now();
    const { verdict } = await checkProposals(this.pool, this.o.keys, rows, {
      site: 'run_index', verdicts: this.verdicts, ...(timing ? { timing: timing.check } : {}),
    });
    if (timing) timing.proofMs += performance.now() - t0;
    let added = 0;
    for (const r of rows) {
      if (verdict.get(r.id) === true && this.store.addFromRead(r.id, rowHint(r), readStamp)) added++;
    }
    return { rows: rows.length, added, last: rows.length < this.o.scanBatch ? null : rows[rows.length - 1]!.id };
  }

  // ── Follow ──────────────────────────────────────────────────────────────────

  /** Runs fn after every follow step already queued (one at a time). */
  private withFollow<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.followChain.then(fn, fn);
    this.followChain = p.catch(() => undefined);
    return p;
  }

  /**
   * Follows the chain for at most `budgetMs`: true if it reached the head. Every
   * step is bounded (followSpan seqs, EVENT_READ_BUDGET_BYTES per query), so a
   * backlog of junk events is worked through a step at a time while the entries
   * already held keep being served.
   */
  catchUp(budgetMs: number): Promise<boolean> {
    return this.withFollow(async () => {
      if (this.watermark === null) return false;
      const until = performance.now() + budgetMs;
      for (;;) {
        const r = await this.followStep();
        if (r === 'caught_up') { this.caughtUpAt = performance.now(); return true; }
        if (r === 'rewind') { this.startRebuild(); return false; }
        if (performance.now() >= until || this.stopped) return false;
      }
    });
  }

  private startRebuild(): void {
    logger.error({ step: 'run_index_rewind', seq_no: this.watermark?.seq }, 'run index: the audit chain no longer holds the event it had followed to (database restored to an earlier point?); rebuilding, keeping the entries held meanwhile');
    this.watermark = null;
    this.state = 'rebuilding';
    this.building = this.scan('rebuilding').catch((err: unknown) => {
      logger.error({ step: 'run_index_build', err }, 'run index: rebuild failed; retrying');
      this.retryBuild();
    });
  }

  private async followStep(): Promise<'caught_up' | 'progress' | 'rewind'> {
    const w = this.watermark!;
    const { rows: hr } = await this.pool.query<{ head_seq: string; w_hash: string | null }>(
      `SELECT h.seq_no AS head_seq, (SELECT e.event_hash FROM public.audit_events e WHERE e.seq_no = $1::bigint) AS w_hash
         FROM public.audit_chain_head h WHERE h.id = 1`, [w.seq]);
    const head = hr[0] ? headSeq(hr[0].head_seq) : 0;
    this.lastHead = head;
    if (head < w.seq || (w.seq > 0 && hr[0]?.w_hash !== w.hash)) return 'rewind';
    if (head === w.seq) return 'caught_up';
    const to = Math.min(head, w.seq + this.o.followSpan);
    const [{ rows: locRows }, { rows: endRows }] = await Promise.all([
      this.pool.query<{ seq_no: string; byte_size: string | null }>(
        `SELECT seq_no, byte_size FROM public.audit_events
          WHERE seq_no > $1::bigint AND seq_no <= $2::bigint AND event_type = ANY($3::text[]) ORDER BY seq_no`,
        [w.seq, to, STATE_CHANGING_TYPES]),
      this.pool.query<{ event_hash: string }>('SELECT event_hash FROM public.audit_events WHERE seq_no = $1::bigint', [to]),
    ]);
    if (!endRows[0]) return 'rewind';
    // Verified page by page; only (seq, run, type, valid) is kept of each event, then applied in seq order.
    const followed: FollowedEvent[] = [];
    await forEachEventAt<EventRow>(this.pool, locRows.map(toLoc), page => {
      for (const r of page) {
        const e = chainedEventFromRow(r);
        followed.push({ seq: e.seqNo, runId: e.actionRunId, type: e.eventType, valid: eventHashProblem(e, this.o.keys) === null });
      }
    });
    await this.readRows([...await this.applyEvents(followed, false)]);
    this.watermark = { seq: to, hash: endRows[0].event_hash };
    return to === head ? 'caught_up' : 'progress';
  }

  /** Applies events in seq order; adds only genuine runs (`own`: this instance wrote them). Returns the runs touched. */
  private async applyEvents(followed: readonly FollowedEvent[], own: boolean): Promise<Set<string>> {
    const proposed = [...new Set(followed.filter(e => e.valid && e.runId !== null && indexActionFor(e.type).kind === 'adds'
      && !this.store.has(e.runId)).map(e => e.runId!))];
    const genuine = new Set<string>();
    if (own) for (const id of proposed) genuine.add(id); // this instance wrote the run and its proposal together
    else if (proposed.length > 0) {
      const { verdict } = await checkProposals(this.pool, this.o.keys, proposed.map(id => ({ id, correlation_id: '' })), { site: 'run_index', verdicts: this.verdicts });
      for (const [id, ok] of verdict) if (ok) genuine.add(id);
    }
    return applyFollowed(this.store, followed, id => genuine.has(id) || this.store.has(id));
  }

  // ── This instance's own events ──────────────────────────────────────────────

  noteLocal(events: readonly ChainedEvent[]): void {
    const now = performance.now();
    for (const e of events) if (e.actionRunId !== null && indexActionFor(e.eventType).kind !== 'ignores') this.pendingLocal.push({ e, at: now });
  }

  /**
   * Applies this instance's own events once they are stored (same seq_no and hash):
   * a committed change shows in the hints at the next poll, whatever the follower's
   * backlog. One that is not stored and is older than the chain head was rolled back.
   */
  freshen(): Promise<void> {
    if (this.pendingLocal.length === 0) return Promise.resolve();
    const p = this.localChain.then(() => this.applyLocal());
    this.localChain = p.catch(() => undefined);
    return p;
  }

  private async applyLocal(): Promise<void> {
    const pending = this.pendingLocal;
    if (pending.length === 0) return;
    this.pendingLocal = [];
    const { rows } = await this.pool.query<{ head: string; seq_no: string | null; event_hash: string | null }>(
      `SELECT h.seq_no AS head, e.seq_no, e.event_hash FROM public.audit_chain_head h
         LEFT JOIN public.audit_events e ON e.seq_no = ANY($1::bigint[]) WHERE h.id = 1`,
      [pending.map(p => p.e.seqNo)]);
    const head = Number(rows[0]?.head ?? 0);
    const stored = new Map(rows.filter(r => r.seq_no !== null).map(r => [Number(r.seq_no), r.event_hash]));
    const now = performance.now();
    const apply: ChainedEvent[] = [];
    for (const p of pending) {
      const h = stored.get(p.e.seqNo);
      if (h === p.e.eventHash) apply.push(p.e);
      else if (h === undefined && p.e.seqNo > head && now - p.at < LOCAL_PENDING_MS) this.pendingLocal.push(p); // not committed yet
      // else: rolled back (another event holds the seq, or the head passed it)
    }
    if (apply.length === 0) return;
    apply.sort((a, b) => a.seqNo - b.seqNo);
    const touched = await this.applyEvents(apply.map(e => ({ seq: e.seqNo, runId: e.actionRunId, type: e.eventType, valid: true })), true);
    await this.readRows([...touched]);
  }

  // ── Row reads ───────────────────────────────────────────────────────────────

  /** Reads these entries' rows (bounded queries) into the hints; a missing row removes its entry. */
  async readRows(ids: readonly string[]): Promise<void> {
    const sorted = [...ids].sort();
    for (let i = 0; i < sorted.length && !this.stopped; i += ROW_CHUNK) {
      const chunk = sorted.slice(i, i + ROW_CHUNK);
      const readStamp = this.store.nextStamp();
      const { rows } = await this.pool.query<HintRow>(
        `SELECT ${ROW_HINT_COLUMNS} FROM action_runs WHERE id = ANY($1::uuid[])`, [chunk]);
      const seen = new Set<string>();
      for (const r of rows) { seen.add(r.id); this.store.applyRow(r.id, rowHint(r), readStamp); }
      for (const id of chunk) if (!seen.has(id)) this.store.removeIfMissing(id, readStamp);
    }
  }

  /** One refresh pass over every entry (never two at once). On failure the hints are kept. */
  async refresh(): Promise<void> {
    if (this.refreshing || this.state === 'building') return;
    this.refreshing = true;
    try {
      await this.readRows(this.store.ids());
      this.refreshState = { ok: true, failures: 0, lastOkAt: performance.now(), lastError: null };
    } catch (err) {
      const first = this.refreshState.ok;
      this.refreshState = { ...this.refreshState, ok: false, failures: this.refreshState.failures + 1, lastError: 'database error' };
      if (first) logger.warn({ step: 'run_index_refresh', err }, 'run index: refresh failed; the hints are kept and the next pass retries');
    } finally {
      this.refreshing = false;
    }
  }

  // ── Reconcile ───────────────────────────────────────────────────────────────

  /**
   * One step of the slow pass: a batch of working rows (adding genuine runs the
   * index lacks), and a batch of entries checked for a verified finishing event
   * (removing them). Never removes an entry because of its row's state.
   */
  async reconcileStep(): Promise<void> {
    if (this.reconciling || this.state !== 'ready') return;
    this.reconciling = true;
    try {
      const c = this.reconcileCursor;
      const st = WORKING_STATES[c.state]!;
      const r = await this.scanStep(st, c.after);
      if (r.last === null) {
        c.after = NIL_UUID;
        c.state = (c.state + 1) % WORKING_STATES.length;
        if (c.state === 0) this.reconcileCycles++;
      } else {
        c.after = r.last;
      }
      await this.removeFinished();
    } finally {
      this.reconciling = false;
    }
  }

  private async removeFinished(): Promise<void> {
    const ids = this.store.ids();
    if (ids.length === 0) return;
    if (this.finishOffset >= ids.length) this.finishOffset = 0;
    const chunk = ids.slice(this.finishOffset, this.finishOffset + ROW_CHUNK);
    this.finishOffset += ROW_CHUNK;
    await forEachEvent<EventRow>(this.pool, 'action_run_id = ANY($1::uuid[]) AND event_type = ANY($2::text[])', [chunk, FINISHING_TYPES], page => {
      for (const e of page.map(chainedEventFromRow)) {
        if (e.actionRunId !== null && eventHashProblem(e, this.o.keys) === null) this.store.remove(e.actionRunId);
      }
    });
  }

  // ── What the paths ask ──────────────────────────────────────────────────────

  /** Runs the executor may pick up: hinted approved, or executing and not claimed. */
  executorCandidates(): { approved: string[]; executing: string[] } {
    return {
      approved: this.store.select('approved'),
      executing: this.store.select('executing', { claimed: false }),
    };
  }

  /**
   * Runs a sweeper job may act on. SQL decides, with database time; this only picks
   * the ids to send. "Now" is the database's clock (one query), never this machine's,
   * and SWEEP_MARGIN_MS more is sent, for hints read before a row's last change.
   */
  async sweepCandidates(job: 'expiry' | 'never_claimed' | 'stale_executing', staleSeconds = 0): Promise<string[]> {
    const { rows } = await this.pool.query<{ us: string }>(
      'SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint AS us');
    const nowUs = Number(rows[0]!.us);
    const margin = SWEEP_MARGIN_MS * 1000;
    if (job === 'expiry') return this.store.select('pending_approval', { field: 'ttl', atMostUs: nowUs + margin });
    return this.store.select('executing', {
      claimed: job === 'stale_executing', field: 'updated', atMostUs: nowUs - staleSeconds * 1_000_000 + margin,
    });
  }
}

/** Extra time a sweep looks ahead in the hints (SQL decides; this only sends a few more ids). */
export const SWEEP_MARGIN_MS = 10 * 60_000;
