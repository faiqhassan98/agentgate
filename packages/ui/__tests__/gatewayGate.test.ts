import { vi, afterEach, beforeEach } from 'vitest';
import {
  GatewayGate, GATE_MAX_IN_FLIGHT, GATE_BUCKET_CAPACITY, GATE_REFILL_PER_SEC, GATE_MAX_WAIT_MS,
  isDecision, usesGatewayBudget, resetGatewayGateForTests,
} from '@/lib/gatewayGate';
import { gatewayFetch } from '@/lib/gateway';

// The UI is one actor to the gateway (5 in flight, bucket 20 refilling 10/s,
// shared by every tab). The gate keeps the UI's own calls inside that.

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); resetGatewayGateForTests(); vi.unstubAllGlobals(); });

describe('gate limits stay inside the gateway defaults', () => {
  it('fewer in flight and a smaller, slower bucket than the gateway allows', () => {
    expect(GATE_MAX_IN_FLIGHT).toBeLessThan(5);
    expect(GATE_BUCKET_CAPACITY).toBeLessThan(20);
    expect(GATE_REFILL_PER_SEC).toBeLessThan(10);
  });
});

describe('GatewayGate', () => {
  it('admits at most maxInFlight at once; a release lets the next one in', async () => {
    const gate = new GatewayGate(2, 100, 100, 4000);
    const a = await gate.acquire();
    const b = await gate.acquire();
    let third: (() => void) | null | undefined;
    void gate.acquire().then(r => { third = r; });
    await vi.advanceTimersByTimeAsync(10);
    expect(third).toBeUndefined();
    expect(gate.stats()).toMatchObject({ inFlight: 2, queued: 1 });
    a!();
    await vi.advanceTimersByTimeAsync(0);
    expect(typeof third).toBe('function');
    // Releasing twice doesn't free a second slot.
    a!();
    expect(gate.stats().inFlight).toBe(2);
    b!(); third!();
    expect(gate.stats().inFlight).toBe(0);
  });

  it('spends one token per request and waits for the bucket to refill', async () => {
    const gate = new GatewayGate(100, 3, 2, 4000);
    for (let i = 0; i < 3; i++) (await gate.acquire())!();
    let next: (() => void) | null | undefined;
    void gate.acquire().then(r => { next = r; });
    await vi.advanceTimersByTimeAsync(400);
    expect(next).toBeUndefined();
    // 2 tokens a second: one is back after 500 ms.
    await vi.advanceTimersByTimeAsync(150);
    expect(typeof next).toBe('function');
  });

  it('a request that waits too long gets null (never sent)', async () => {
    const gate = new GatewayGate(1, 100, 100, 4000);
    const held = await gate.acquire();
    let late: (() => void) | null | undefined;
    void gate.acquire().then(r => { late = r; });
    await vi.advanceTimersByTimeAsync(3999);
    expect(late).toBeUndefined();
    await vi.advanceTimersByTimeAsync(2);
    expect(late).toBeNull();
    expect(gate.stats().queued).toBe(0);
    held!();
    expect(gate.stats().inFlight).toBe(0);
  });

  it('a full queue answers null straight away', async () => {
    const gate = new GatewayGate(1, 100, 100, 4000, 2);
    await gate.acquire();
    void gate.acquire(); void gate.acquire();
    await expect(gate.acquire()).resolves.toBeNull();
  });

  it('decisions go ahead of waiting polls (in their own order)', async () => {
    const gate = new GatewayGate(1, 100, 100, 4000);
    const first = await gate.acquire();
    const order: string[] = [];
    const take = (name: string, priority: boolean) =>
      void gate.acquire(priority).then(r => { order.push(name); r!(); });
    take('poll-1', false); take('poll-2', false); take('approve', true); take('reject', true);
    first!();
    await vi.advanceTimersByTimeAsync(0);
    expect(order).toEqual(['approve', 'reject', 'poll-1', 'poll-2']);
  });
});

describe('which requests use the gate', () => {
  it('everything the gateway throttles; not /health, /ready or /receipt-keys', () => {
    for (const p of ['/runs?limit=25', '/audit', '/approval/x/approve', '/circuit-breakers', '/catalog', '/actions/x/detail']) {
      expect(usesGatewayBudget(p)).toBe(true);
    }
    for (const p of ['/health', '/ready', '/receipt-keys', '/receipt-keys?x=1']) {
      expect(usesGatewayBudget(p)).toBe(false);
    }
    expect(usesGatewayBudget('/healthz')).toBe(true);
  });

  it('only POST approve/reject count as decisions', () => {
    expect(isDecision('/approval/abc/approve', 'POST')).toBe(true);
    expect(isDecision('/approval/abc/reject', 'post')).toBe(true);
    expect(isDecision('/approval/abc/approve', 'GET')).toBe(false);
    expect(isDecision('/approval/abc/detail', 'POST')).toBe(false);
    expect(isDecision('/approval/a/b/approve', 'POST')).toBe(false);
    expect(isDecision(`/approval/${'x'.repeat(101)}/approve`, 'POST')).toBe(false);
  });
});

describe('gatewayFetch through the gate', () => {
  it('holds the slot until the body has been read, then releases it', async () => {
    const gate = new GatewayGate(1, 100, 100, 4000);
    resetGatewayGateForTests(gate);
    let finishBody!: () => void;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode('{"runs":'));
        finishBody = () => { c.enqueue(new TextEncoder().encode('[]}')); c.close(); };
      },
    });
    vi.stubGlobal('fetch', vi.fn(async () => new Response(body, { status: 200, headers: { 'content-type': 'application/json' } })));
    const pending = gatewayFetch('/runs');
    await vi.advanceTimersByTimeAsync(0);
    expect(gate.stats().inFlight).toBe(1);
    finishBody();
    const res = await pending;
    expect(gate.stats().inFlight).toBe(0);
    expect(await res.json()).toEqual({ runs: [] });
  });

  it('releases the slot when the request fails', async () => {
    const gate = new GatewayGate(1, 100, 100, 4000);
    resetGatewayGateForTests(gate);
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fetch failed')));
    expect((await gatewayFetch('/runs')).status).toBe(502);
    expect(gate.stats().inFlight).toBe(0);
  });

  it('answers 429 RATE_LIMITED with Retry-After, without calling the gateway, when the wait is too long', async () => {
    const gate = new GatewayGate(1, 100, 100, GATE_MAX_WAIT_MS);
    resetGatewayGateForTests(gate);
    await gate.acquire(); // the only slot stays busy
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const pending = gatewayFetch('/runs');
    await vi.advanceTimersByTimeAsync(GATE_MAX_WAIT_MS + 1);
    const res = await pending;
    expect(res.status).toBe(429);
    expect(res.headers.get('Retry-After')).toBe('1');
    expect(await res.json()).toEqual({ error: 'RATE_LIMITED' });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('/health skips the gate even when it is full', async () => {
    const gate = new GatewayGate(1, 100, 100, 4000);
    resetGatewayGateForTests(gate);
    await gate.acquire();
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{"status":"ok"}', { status: 200 })));
    expect((await gatewayFetch('/health')).status).toBe(200);
  });

  it('a 204 passes through with no body', async () => {
    resetGatewayGateForTests(new GatewayGate(1, 100, 100, 4000));
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 204 })));
    const res = await gatewayFetch('/runs');
    expect(res.status).toBe(204);
    expect(res.body).toBeNull();
  });
});
