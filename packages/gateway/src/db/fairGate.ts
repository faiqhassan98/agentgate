/**
 * A counting gate: at most `capacity` units held at once. Waiters are served in
 * order within two classes. Urgent ones go first, but after URGENT_STREAK urgent
 * grants in a row an ordinary waiter gets its turn, so neither class can starve
 * the other. The next waiter in line is never overtaken by a smaller one behind
 * it, so a large request can't starve either.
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

  /** Resolves with the release function (call it exactly once; more calls do nothing). A weight over the capacity takes all of it. */
  acquire(weight: number, urgent = false): Promise<() => void> {
    const w = Math.min(Math.max(1, weight), this.capacity);
    return new Promise(resolve => {
      (urgent ? this.urgent : this.ordinary).push({
        weight: w,
        grant: () => {
          let done = false;
          resolve(() => {
            if (done) return;
            done = true;
            this.used -= w;
            this.next();
          });
        },
      });
      this.next();
    });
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
