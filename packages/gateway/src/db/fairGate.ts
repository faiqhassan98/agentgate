/**
 * A counting gate: at most `capacity` units held at once. Waiters are served in
 * order within two classes. Urgent ones go first, but after URGENT_STREAK urgent
 * grants in a row an ordinary waiter gets its turn, so neither class can starve
 * the other. The next waiter in line is never overtaken by a smaller one behind
 * it, so a large request can't starve either. A waiter can leave (its signal aborts):
 * the others keep their order, and the next one is served if it was the one in the way.
 */
export const URGENT_STREAK = 4;

interface Waiter { weight: number; grant: () => void }

export class FairGate {
  private used = 0;
  private streak = 0;
  private readonly urgent: Waiter[] = [];
  private readonly ordinary: Waiter[] = [];
  /** The most units ever held at once (tests). */
  peak = 0;

  constructor(readonly capacity: number) {}

  get held(): number { return this.used; }
  get waiting(): number { return this.urgent.length + this.ordinary.length; }

  /**
   * Resolves with the release function (call it exactly once; more calls do nothing). A weight
   * over the capacity takes all of it. With a signal: null once it has aborted, and then
   * nothing is held, whether the caller was still waiting or had just been served.
   */
  acquire(weight: number, urgent?: boolean): Promise<() => void>;
  acquire(weight: number, urgent: boolean, signal: AbortSignal | undefined): Promise<(() => void) | null>;
  async acquire(weight: number, urgent = false, signal?: AbortSignal): Promise<(() => void) | null> {
    if (signal?.aborted) return null;
    const w = Math.min(Math.max(1, weight), this.capacity);
    const queue = urgent ? this.urgent : this.ordinary;
    const served = await new Promise<boolean>(resolve => {
      const waiter: Waiter = { weight: w, grant: () => { signal?.removeEventListener('abort', leave); resolve(true); } };
      const leave = (): void => {
        queue.splice(queue.indexOf(waiter), 1); // still there: being served removes this listener
        resolve(false);
        this.next();
      };
      signal?.addEventListener('abort', leave, { once: true });
      queue.push(waiter);
      this.next();
    });
    if (!served) return null;
    let done = false;
    const release = (): void => {
      if (done) return;
      done = true;
      this.used -= w;
      this.next();
    };
    if (signal?.aborted) { release(); return null; } // served, then aborted before this ran
    return release;
  }

  private next(): void {
    for (;;) {
      const fromUrgent = this.urgent.length > 0 && (this.streak < URGENT_STREAK || this.ordinary.length === 0);
      const queue = fromUrgent ? this.urgent : this.ordinary;
      const w = queue[0];
      if (w === undefined || this.used + w.weight > this.capacity) return;
      queue.shift();
      this.streak = fromUrgent ? this.streak + 1 : 0;
      this.used += w.weight;
      this.peak = Math.max(this.peak, this.used);
      w.grant();
    }
  }
}
