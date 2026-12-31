/**
 * The run index's entries: the genuine runs in a working state, each with hints
 * (src/runIndex/index.ts says where they come from and who reads them).
 *
 * A hint is never trusted: every path that acts on a run selects it in SQL by
 * the row's current_state and filters, and proves it in full. Hints only decide
 * which few ids a path sends to SQL, so that cost doesn't grow with the junk
 * rows the database login can write (or with the index: SQL gets the ids whose
 * hints match, not every indexed id).
 *
 * Compact: a Map from id to slot, and the hints in typed arrays by slot (about
 * 10 MB per 100k entries, measured in the load suite).
 *
 * Stamps: every change carries a stamp from one counter. An event (verified, or
 * this instance's own) applies at once with a new stamp. A row read applies only
 * to an entry whose stamp is older than the moment the read began, so it never
 * overwrites a hint changed after its read began, nor a newer read.
 */
import { performance } from 'node:perf_hooks';
import { logger } from '../logger';
import { indexActionFor, type HintState, type IndexAction } from './classify';

const STATES: readonly HintState[] = ['proposed', 'pending_approval', 'approved', 'executing', 'outcome_unknown', 'other'];
const CODE: Readonly<Record<string, number>> = Object.fromEntries(STATES.map((s, i) => [s, i]));
const OTHER = CODE['other']!;
const CLAIMED = 1;
const ROW_KNOWN = 2;
/** Removed ids remembered (see addFromRead). */
const REMOVED_KEPT = 100_000;

/** What a row read says about a run (times in microseconds since 1970, UTC; null: none or not finite). */
export interface RowHint {
  state: string;
  claimed: boolean;
  createdUs: number | null;
  updatedUs: number | null;
  ttlUs: number | null;
}

export interface Hint extends RowHint {
  state: HintState;
  /** A row read has filled the times. */
  rowKnown: boolean;
  stamp: number;
}

export type QueueSort = 'created_at_asc' | 'updated_at_desc';
/** A run's position in a list: its sort time (microseconds) and id. */
export interface QueueKey { t: number; id: string }

/** SQL order: (created_at, id) ascending, or (updated_at, id) descending. Ids compare as lowercase UUID text, as PostgreSQL compares uuid. */
export function keyCompare(a: QueueKey, b: QueueKey, sort: QueueSort): number {
  const byTime = a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  return sort === 'created_at_asc' ? byTime : -byTime;
}

export interface StoreOptions {
  /** Warn when the index holds more entries than this (it never drops one). */
  warnEntries?: number;
  warnEveryMs?: number;
  onOverLimit?: (size: number) => void;
}

const nan = (v: number | null): number => (v === null || !Number.isFinite(v) ? NaN : v);
const orNull = (v: number): number | null => (Number.isNaN(v) ? null : v);

export class IndexStore {
  private readonly slotOf = new Map<string, number>();
  private idAt: Array<string | undefined> = [];
  private free: number[] = [];
  private cap = 0;
  private state = new Uint8Array(0);
  private flags = new Uint8Array(0);
  private created = new Float64Array(0);
  private updated = new Float64Array(0);
  private ttl = new Float64Array(0);
  private stamps = new Float64Array(0);
  private tick = 0;
  private readonly removed = new Map<string, number>();
  private lastWarn = -Infinity;
  private readonly warnEntries: number;
  private readonly warnEveryMs: number;
  private readonly onOverLimit: (size: number) => void;

  constructor(opts: StoreOptions = {}) {
    this.warnEntries = opts.warnEntries ?? Infinity;
    this.warnEveryMs = opts.warnEveryMs ?? 10 * 60_000;
    this.onOverLimit = opts.onOverLimit ?? ((size) => {
      logger.warn({ step: 'run_index_over_limit', entries: size, limit: this.warnEntries },
        'run index: more entries than RUN_INDEX_WARN_ENTRIES (none is dropped); genuine runs are piling up in working states');
    });
    this.grow(1024);
  }

  get size(): number { return this.slotOf.size; }

  /** A new stamp (later than every stamp handed out before). */
  nextStamp(): number { return ++this.tick; }

  has(id: string): boolean { return this.slotOf.has(id); }

  hint(id: string): Hint | undefined {
    const s = this.slotOf.get(id);
    if (s === undefined) return undefined;
    return {
      state: STATES[this.state[s]!]!, claimed: (this.flags[s]! & CLAIMED) !== 0, rowKnown: (this.flags[s]! & ROW_KNOWN) !== 0,
      createdUs: orNull(this.created[s]!), updatedUs: orNull(this.updated[s]!), ttlUs: orNull(this.ttl[s]!), stamp: this.stamps[s]!,
    };
  }

  /** Adds a run (state hint 'proposed', no row hints yet). False if it is already there (nothing changes). */
  add(id: string, stamp: number): boolean {
    if (this.slotOf.has(id)) return false;
    let s = this.free.pop();
    if (s === undefined) {
      if (this.idAt.length >= this.cap) this.grow(this.cap * 2);
      s = this.idAt.length;
      this.idAt.push(id);
    } else {
      this.idAt[s] = id;
    }
    this.slotOf.set(id, s);
    this.state[s] = CODE['proposed']!;
    this.flags[s] = 0;
    this.created[s] = NaN;
    this.updated[s] = NaN;
    this.ttl[s] = NaN;
    this.stamps[s] = stamp;
    if (this.slotOf.size > this.warnEntries) {
      const now = performance.now(); // a monotonic interval timer, not a time of day
      if (now - this.lastWarn >= this.warnEveryMs) {
        this.lastWarn = now;
        this.onOverLimit(this.slotOf.size);
      }
    }
    return true;
  }

  remove(id: string): boolean {
    const s = this.slotOf.get(id);
    if (s === undefined) return false;
    this.slotOf.delete(id);
    this.idAt[s] = undefined;
    this.free.push(s);
    // Remembered for a while, so a row read that began before this can't add it back.
    this.removed.set(id, ++this.tick);
    if (this.removed.size > REMOVED_KEPT) {
      const oldest = this.removed.keys().next().value;
      if (oldest !== undefined) this.removed.delete(oldest);
    }
    return true;
  }

  /**
   * Adds a genuine run found by a row read that began at `readStamp` (the build, a
   * rebuild, the reconcile pass), with its row hints. Not if it was removed after
   * the read began (a verified finishing event came in meanwhile). True if added.
   */
  addFromRead(id: string, row: RowHint, readStamp: number): boolean {
    if (this.slotOf.has(id)) { this.applyRow(id, row, readStamp); return false; }
    if ((this.removed.get(id) ?? 0) >= readStamp) return false;
    this.add(id, 0);
    this.applyRow(id, row, readStamp);
    return true;
  }

  /** A verified (or this instance's own) event. Updates and removes apply to runs already here. */
  applyEvent(id: string, action: IndexAction, stamp: number): void {
    if (action.kind === 'adds') { this.add(id, stamp); return; }
    if (action.kind === 'removes') { this.remove(id); return; }
    if (action.kind !== 'updates') return;
    const s = this.slotOf.get(id);
    if (s === undefined) return;
    this.state[s] = CODE[action.state]!;
    if (action.claimed) this.flags[s]! |= CLAIMED;
    else if (action.state === 'executing') this.flags[s]! &= ~CLAIMED;
    this.stamps[s] = Math.max(this.stamps[s]!, stamp);
  }

  /**
   * A row read that began at `readStamp`. Applies only if nothing changed the entry
   * since (its stamp is older). Never adds or removes. True if it applied.
   */
  applyRow(id: string, row: RowHint, readStamp: number): boolean {
    const s = this.slotOf.get(id);
    if (s === undefined || this.stamps[s]! >= readStamp) return false;
    this.state[s] = CODE[row.state] ?? OTHER;
    this.flags[s] = (row.claimed ? CLAIMED : 0) | ROW_KNOWN;
    this.created[s] = nan(row.createdUs);
    this.updated[s] = nan(row.updatedUs);
    this.ttl[s] = nan(row.ttlUs);
    this.stamps[s] = readStamp;
    return true;
  }

  /** A read that began at `readStamp` found no row: removes the entry unless something changed it since. */
  removeIfMissing(id: string, readStamp: number): boolean {
    const s = this.slotOf.get(id);
    if (s === undefined || this.stamps[s]! >= readStamp) return false;
    return this.remove(id);
  }

  /** Every id (a copy). */
  ids(): string[] {
    return [...this.slotOf.keys()];
  }

  /** Ids whose hints pass `pred` (state, claimed, times; NaN when unknown). */
  idsWhere(pred: (h: { state: HintState; claimed: boolean; rowKnown: boolean; createdUs: number; updatedUs: number; ttlUs: number }) => boolean): string[] {
    const out: string[] = [];
    for (let s = 0; s < this.idAt.length; s++) {
      const id = this.idAt[s];
      if (id === undefined) continue;
      if (pred({
        state: STATES[this.state[s]!]!, claimed: (this.flags[s]! & CLAIMED) !== 0, rowKnown: (this.flags[s]! & ROW_KNOWN) !== 0,
        createdUs: this.created[s]!, updatedUs: this.updated[s]!, ttlUs: this.ttl[s]!,
      })) out.push(id);
    }
    return out;
  }

  /**
   * Ids with state hint `state` (and, if given, the claimed flag), whose `field` time
   * is at most `atMostUs` or unknown. No allocation per entry: this runs every poll.
   */
  select(state: HintState, opts: { claimed?: boolean; field?: 'ttl' | 'updated'; atMostUs?: number; rowUnknown?: boolean } = {}): string[] {
    const code = CODE[state]!;
    const times = opts.field === 'ttl' ? this.ttl : opts.field === 'updated' ? this.updated : null;
    const out: string[] = [];
    for (let s = 0; s < this.idAt.length; s++) {
      const id = this.idAt[s];
      if (id === undefined || this.state[s] !== code) continue;
      const f = this.flags[s]!;
      if (opts.claimed !== undefined && ((f & CLAIMED) !== 0) !== opts.claimed) continue;
      if (opts.rowUnknown === true && (f & ROW_KNOWN) !== 0) continue;
      if (times !== null && opts.atMostUs !== undefined) {
        const t = times[s]!;
        if (!Number.isNaN(t) && t > opts.atMostUs) continue;
      }
      out.push(id);
    }
    return out;
  }

  /** How many entries have this state hint. */
  countInState(state: HintState): number {
    const code = CODE[state]!;
    let n = 0;
    for (let s = 0; s < this.idAt.length; s++) if (this.idAt[s] !== undefined && this.state[s] === code) n++;
    return n;
  }

  /**
   * The first `k` entries with state hint `state` and a known sort time, in list order,
   * strictly after `after`. O(entries x log k): no full sort.
   */
  topK(state: HintState, sort: QueueSort, after: QueueKey | null, k: number): QueueKey[] {
    const code = CODE[state]!;
    const times = sort === 'created_at_asc' ? this.created : this.updated;
    const best: QueueKey[] = [];
    for (let s = 0; s < this.idAt.length; s++) {
      const id = this.idAt[s];
      if (id === undefined || this.state[s] !== code) continue;
      const t = times[s]!;
      if (Number.isNaN(t)) continue;
      const key = { t, id };
      if (after !== null && keyCompare(key, after, sort) <= 0) continue;
      if (best.length === k && keyCompare(key, best[k - 1]!, sort) >= 0) continue;
      // Binary insertion.
      let lo = 0;
      let hi = best.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (keyCompare(best[mid]!, key, sort) < 0) lo = mid + 1; else hi = mid;
      }
      best.splice(lo, 0, key);
      if (best.length > k) best.pop();
    }
    return best;
  }

  private grow(n: number): void {
    const next = Math.max(n, 1024);
    const copyU8 = (a: Uint8Array) => { const b = new Uint8Array(next); b.set(a); return b; };
    const copyF64 = (a: Float64Array) => { const b = new Float64Array(next); b.set(a); return b; };
    this.state = copyU8(this.state);
    this.flags = copyU8(this.flags);
    this.created = copyF64(this.created);
    this.updated = copyF64(this.updated);
    this.ttl = copyF64(this.ttl);
    this.stamps = copyF64(this.stamps);
    this.cap = next;
  }
}

/** An audit event as the follower sees it (valid: its own HMAC verified). */
export interface FollowedEvent { seq: number; runId: string | null; type: string; valid: boolean }

/**
 * Applies followed events in seq order. A valid 'proposed' event adds its run if
 * `genuine` says the run's first proposed event verifies; other valid state changes
 * update or remove runs already here; invalid events change nothing. Returns the
 * runs touched (their rows are read next, for the times).
 */
export function applyFollowed(store: IndexStore, events: readonly FollowedEvent[], genuine: (runId: string) => boolean): Set<string> {
  const touched = new Set<string>();
  for (const e of events) {
    if (!e.valid || e.runId === null) continue;
    const action = indexActionFor(e.type);
    if (action.kind === 'ignores') continue;
    if (action.kind === 'adds' && !genuine(e.runId)) continue;
    store.applyEvent(e.runId, action, store.nextStamp());
    if (store.has(e.runId)) touched.add(e.runId);
  }
  return touched;
}
