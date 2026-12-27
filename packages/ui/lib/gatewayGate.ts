/**
 * Keeps the UI's own calls inside the gateway's per-actor limits.
 *
 * Every browser tab, poll and decision reaches the gateway as one actor (the
 * UI's APPROVER_TOKEN), and the gateway allows that actor 5 requests in flight
 * and a token bucket of 20 refilling at 10/s (MAX_INFLIGHT_PER_ACTOR,
 * RATE_BUCKET_CAPACITY, RATE_REFILL_PER_SEC defaults). All of those requests
 * pass through this one Next.js server process, so this gate admits at most
 * GATE_MAX_IN_FLIGHT at a time and spends tokens from a smaller bucket,
 * leaving headroom for timing skew. Approve and reject go to the front of the
 * queue. A request that waits longer than GATE_MAX_WAIT_MS is answered here
 * with 429 RATE_LIMITED: it was never sent, so nothing happened.
 *
 * Paths the gateway serves before its throttle (/health, /ready,
 * /receipt-keys) don't use the gate.
 */

export const GATE_MAX_IN_FLIGHT = 4;
export const GATE_BUCKET_CAPACITY = 16;
export const GATE_REFILL_PER_SEC = 8;
export const GATE_MAX_WAIT_MS = 4000;
export const GATE_MAX_QUEUE = 64;

const UNTHROTTLED = ['/health', '/ready', '/receipt-keys'];

export function usesGatewayBudget(path: string): boolean {
  const p = path.split('?')[0]!;
  return !UNTHROTTLED.some(u => p === u || p.startsWith(`${u}/`));
}

/** Decisions jump the queue: a poll must never make an approve wait. */
export function isDecision(path: string, method: string | undefined): boolean {
  return (method ?? 'GET').toUpperCase() === 'POST' && /^\/approval\/[^/?]{1,100}\/(approve|reject)$/.test(path);
}

interface Waiter { priority: boolean; resolve: (release: (() => void) | null) => void; timer: ReturnType<typeof setTimeout> }

export class GatewayGate {
  private inFlight = 0;
  private tokens: number;
  private last: number;
  private queue: Waiter[] = [];
  private wake: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly maxInFlight = GATE_MAX_IN_FLIGHT,
    private readonly capacity = GATE_BUCKET_CAPACITY,
    private readonly refillPerSec = GATE_REFILL_PER_SEC,
    private readonly maxWaitMs = GATE_MAX_WAIT_MS,
    private readonly maxQueue = GATE_MAX_QUEUE,
    private readonly now: () => number = () => Date.now(),
  ) {
    this.tokens = capacity;
    this.last = this.now();
  }

  /** Resolves with a release function, or null if it waited too long (nothing was sent). */
  acquire(priority = false): Promise<(() => void) | null> {
    return new Promise(resolve => {
      if (this.queue.length >= this.maxQueue) { resolve(null); return; }
      const waiter: Waiter = {
        priority,
        resolve,
        timer: setTimeout(() => {
          const i = this.queue.indexOf(waiter);
          if (i !== -1) { this.queue.splice(i, 1); resolve(null); }
        }, this.maxWaitMs),
      };
      const at = priority ? this.queue.findIndex(w => !w.priority) : -1;
      if (at === -1) this.queue.push(waiter); else this.queue.splice(at, 0, waiter);
      this.pump();
    });
  }

  /** For tests and diagnostics. */
  stats(): { inFlight: number; queued: number; tokens: number } {
    this.refill();
    return { inFlight: this.inFlight, queued: this.queue.length, tokens: this.tokens };
  }

  private refill() {
    const t = this.now();
    this.tokens = Math.min(this.capacity, this.tokens + ((t - this.last) / 1000) * this.refillPerSec);
    this.last = t;
  }

  private pump() {
    this.refill();
    while (this.queue.length > 0 && this.inFlight < this.maxInFlight && this.tokens >= 1) {
      const w = this.queue.shift()!;
      clearTimeout(w.timer);
      this.tokens -= 1;
      this.inFlight += 1;
      let released = false;
      w.resolve(() => {
        if (released) return;
        released = true;
        this.inFlight -= 1;
        this.pump();
      });
    }
    // Waiting only for a token: come back when one has refilled.
    if (this.queue.length > 0 && this.inFlight < this.maxInFlight && this.tokens < 1 && this.wake === null) {
      const ms = Math.ceil(((1 - this.tokens) / this.refillPerSec) * 1000);
      this.wake = setTimeout(() => { this.wake = null; this.pump(); }, ms);
    }
  }
}

// One gate per server process, even if the bundler loads this module more than once.
const KEY = Symbol.for('pactra.gatewayGate');
type WithGate = typeof globalThis & { [KEY]?: GatewayGate };

export function gatewayGate(): GatewayGate {
  const g = globalThis as WithGate;
  return (g[KEY] ??= new GatewayGate());
}

/** Tests only. */
export function resetGatewayGateForTests(gate?: GatewayGate): void {
  (globalThis as WithGate)[KEY] = gate ?? new GatewayGate();
}
