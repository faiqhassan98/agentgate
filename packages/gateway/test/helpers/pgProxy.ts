/**
 * Test-only TCP proxy between a gateway (or CLI) and Postgres, for outage tests.
 *
 *  - cut():     destroys every open connection and refuses new ones, like a
 *               Postgres restart or failover in progress;
 *  - restore(): accepts connections again.
 *  - faults:    one-shot faults that fire on a COMMIT (or on a marker), so a
 *               test can lose the connection exactly before or after COMMIT.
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
  | { kind: 'commit'; landed: boolean; marker?: string }
  /** Drop the connection as soon as the client sends SQL containing marker. */
  | { kind: 'marker'; marker: string };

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

interface Pair { client: Socket; upstream: Socket; sql: string; killOnReply: boolean }

export class PgProxy {
  private server: Server | null = null;
  private readonly pairs = new Set<Pair>();
  private down = false;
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

  get open(): number { return this.pairs.size; }

  async close(): Promise<void> {
    this.cut();
    await new Promise<void>(r => (this.server ? this.server.close(() => r()) : r()));
  }

  private drop(p: Pair): void {
    this.pairs.delete(p);
    p.client.destroy();
    p.upstream.destroy();
  }

  private onConnection(client: Socket): void {
    client.on('error', () => { /* the gateway side went away */ });
    if (this.down) { client.destroy(); return; }
    this.accepted++;
    const upstream = connect(this.target.port, this.target.host);
    upstream.on('error', () => { /* Postgres side went away */ });
    const p: Pair = { client, upstream, sql: '', killOnReply: false };
    this.pairs.add(p);

    client.on('data', (chunk: Buffer) => {
      if (!this.pairs.has(p)) return;
      const isCommit = chunk.includes(COMMIT);
      const text = chunk.toString('latin1');
      const f = this.faults.take(fault =>
        fault.kind === 'marker'
          ? text.includes(fault.marker)
          : isCommit && (fault.marker === undefined || p.sql.includes(fault.marker)),
      );
      if (f?.kind === 'marker' || (f?.kind === 'commit' && !f.landed)) { this.drop(p); return; }
      if (f?.kind === 'commit' && f.landed) p.killOnReply = true;
      upstream.write(chunk);
      if (isCommit || chunk.includes(ROLLBACK)) p.sql = '';
      else if (p.sql.length < 65_536) p.sql += text;
    });
    upstream.on('data', (chunk: Buffer) => {
      if (!this.pairs.has(p)) return;
      // Postgres answered the COMMIT: it has committed. The client never sees the answer.
      if (p.killOnReply) { this.drop(p); return; }
      client.write(chunk);
    });
    const end = () => { if (this.pairs.has(p)) this.drop(p); };
    client.on('close', end);
    upstream.on('close', end);
  }
}
