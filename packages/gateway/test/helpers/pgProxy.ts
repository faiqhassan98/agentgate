/**
 * Test-only TCP proxy between a gateway (or CLI) and Postgres, for outage tests.
 *
 *  - cut():     destroys every open connection and refuses new ones, like a
 *               Postgres restart or failover in progress;
 *  - restore(): accepts connections again.
 *  - stall():   a silent network stall: stops forwarding in both directions
 *               but closes nothing; new connections are accepted and then
 *               get no bytes either. Only the client's own timeouts notice.
 *  - unstall(): new connections work again. Stalled ones stay stalled (dead
 *               to the client, which must time them out itself).
 *  - noticed(): resolves once the gateway has closed the connections of the given
 *               Postgres processes, for a test that ends them in Postgres (passServerClose).
 *  - faults:    one-shot faults that fire on a COMMIT (or on a marker), so a
 *               test can lose the connection exactly before or after COMMIT.
 *               With stall: true the connection is frozen instead of closed.
 *
 * Several proxies can share one FaultSwitch: a fault then fires once, on
 * whichever proxied connection reaches it first.
 *
 * pg sends a parameterless query (BEGIN, COMMIT, ROLLBACK) as one simple-query
 * message, so "COMMIT\0" in the client's byte stream is the COMMIT itself.
 * Markers are matched against the SQL text sent earlier on the same connection
 * since its last COMMIT/ROLLBACK, so a fault can target one transaction.
 */
import { createServer, connect, type Server, type Socket } from 'node:net';

export type Fault =
  /** Lose the connection at COMMIT. landed=true: Postgres commits, the client never hears back.
   *  landed=false: the COMMIT never reaches Postgres, which rolls the transaction back. */
  | { kind: 'commit'; landed: boolean; marker?: string; stall?: boolean }
  /** Drop the connection as soon as the client sends SQL containing marker (it never reaches Postgres). */
  | { kind: 'marker'; marker: string; stall?: boolean };

export class FaultSwitch {
  private fault: Fault | null = null;
  private onFire: (() => void) | null = null;
  fired = 0;

  /** Arms a one-shot fault; the promise resolves when it fires. */
  arm(f: Fault): Promise<void> {
    this.fault = f;
    return new Promise(resolve => { this.onFire = resolve; });
  }

  disarm(): void { this.fault = null; this.onFire = null; }

  /** Called by a proxy connection; returns the fault if this call claims it. */
  take(test: (f: Fault) => boolean): Fault | null {
    const f = this.fault;
    if (f === null || !test(f)) return null;
    this.fault = null;
    this.fired++;
    const done = this.onFire; this.onFire = null;
    done?.();
    return f;
  }
}

const COMMIT = Buffer.from('COMMIT\0');
const ROLLBACK = Buffer.from('ROLLBACK\0');
/** Postgres' BackendKeyData message: type, length 12, then the process id (4 bytes) and a secret. */
const BACKEND_KEY = Buffer.from([0x4b, 0, 0, 0, 12]);

interface Pair {
  client: Socket; upstream: Socket | null; sql: string; killOnReply: boolean; frozen: boolean;
  /** Postgres' process id for the connection, once it has told the client (BackendKeyData), and the bytes read until then. */
  pid: number | null; greeting: Buffer;
}

export class PgProxy {
  private server: Server | null = null;
  private readonly pairs = new Set<Pair>();
  private down = false;
  private stalled = false;
  /**
   * When Postgres ends a connection, close the client's side as Postgres would and wait for the
   * client to close its own, instead of dropping both at once. noticed() needs it.
   */
  passServerClose = false;
  private readonly watchers = new Set<() => void>();
  port = 0;
  /** Connections accepted so far (a reconnect shows up as a new one). */
  accepted = 0;

  constructor(
    private readonly target: { host: string; port: number },
    readonly faults: FaultSwitch = new FaultSwitch(),
  ) {}

  async start(): Promise<number> {
    this.server = createServer(sock => this.onConnection(sock));
    await new Promise<void>(r => this.server!.listen(0, '127.0.0.1', r));
    const addr = this.server.address();
    if (!addr || typeof addr !== 'object') throw new Error('proxy has no port');
    this.port = addr.port;
    return this.port;
  }

  /** Rewrites a postgres URL to go through this proxy. */
  url(dbUrl: string): string {
    const u = new URL(dbUrl);
    u.hostname = '127.0.0.1';
    u.port = String(this.port);
    return u.toString();
  }

  cut(): void {
    this.down = true;
    for (const p of [...this.pairs]) this.drop(p);
  }

  restore(): void { this.down = false; }

  stall(): void {
    this.stalled = true;
    for (const p of this.pairs) p.frozen = true;
  }

  unstall(): void { this.stalled = false; }

  /**
   * Resolves once the client has closed the connections of these Postgres processes (what
   * pg_terminate_backend was given; it returns before they end). A client closes its side only
   * after reading that the connection ended, so its pool can't hand one of them out any more.
   */
  async noticed(pids: readonly number[]): Promise<void> {
    if (!this.passServerClose) throw new Error('noticed() needs passServerClose');
    const open = () => [...this.pairs].some(p => p.pid !== null && pids.includes(p.pid));
    while (open()) await new Promise<void>(r => { this.watchers.add(r); });
  }

  /** Connections frozen by stall() or a stall fault that the client has not closed yet. */
  get frozen(): number { return [...this.pairs].filter(p => p.frozen).length; }

  get open(): number { return this.pairs.size; }

  async close(): Promise<void> {
    this.cut();
    await new Promise<void>(r => (this.server ? this.server.close(() => r()) : r()));
  }

  private drop(p: Pair): void {
    this.pairs.delete(p);
    p.client.destroy();
    p.upstream?.destroy();
    for (const w of this.watchers) w();
    this.watchers.clear();
  }

  private onConnection(client: Socket): void {
    client.on('error', () => { /* the gateway side went away */ });
    if (this.down) { client.destroy(); return; }
    this.accepted++;
    if (this.stalled) {
      // Accepted, then silence: the startup packet is never answered.
      const p: Pair = { client, upstream: null, sql: '', killOnReply: false, frozen: true, pid: null, greeting: Buffer.alloc(0) };
      this.pairs.add(p);
      client.on('close', () => { if (this.pairs.has(p)) this.drop(p); });
      return;
    }
    const upstream = connect(this.target.port, this.target.host);
    upstream.on('error', () => { /* Postgres side went away */ });
    const p: Pair = { client, upstream, sql: '', killOnReply: false, frozen: false, pid: null, greeting: Buffer.alloc(0) };
    this.pairs.add(p);

    client.on('data', (chunk: Buffer) => {
      if (!this.pairs.has(p) || p.frozen) return;
      const isCommit = chunk.includes(COMMIT);
      const text = chunk.toString('latin1');
      const f = this.faults.take(fault =>
        fault.kind === 'marker'
          ? text.includes(fault.marker)
          : isCommit && (fault.marker === undefined || p.sql.includes(fault.marker)),
      );
      const lost = f?.kind === 'marker' || (f?.kind === 'commit' && !f.landed);
      if (lost) {
        // The chunk never reaches Postgres.
        if (f!.stall) p.frozen = true; else this.drop(p);
        return;
      }
      if (f?.kind === 'commit' && f.landed) p.killOnReply = true;
      if (f?.kind === 'commit' && f.landed && f.stall) {
        // Postgres gets the COMMIT; the client never hears anything again.
        upstream.write(chunk);
        p.frozen = true;
        return;
      }
      upstream.write(chunk);
      if (isCommit || chunk.includes(ROLLBACK)) p.sql = '';
      else if (p.sql.length < 65_536) p.sql += text;
    });
    upstream.on('data', (chunk: Buffer) => {
      if (!this.pairs.has(p) || p.frozen) return;
      // Postgres answered the COMMIT: it has committed. The client never sees the answer.
      if (p.killOnReply) { this.drop(p); return; }
      if (p.pid === null) {
        p.greeting = Buffer.concat([p.greeting, chunk]);
        const at = p.greeting.indexOf(BACKEND_KEY);
        if (at !== -1 && p.greeting.length >= at + BACKEND_KEY.length + 4) {
          p.pid = p.greeting.readInt32BE(at + BACKEND_KEY.length);
          p.greeting = Buffer.alloc(0);
        }
      }
      client.write(chunk);
    });
    const end = () => { if (this.pairs.has(p)) this.drop(p); };
    client.on('close', end);
    upstream.on('close', () => { if (this.passServerClose && !client.destroyed) client.end(); else end(); });
  }
}
