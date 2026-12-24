import { sanitizeFailureMessage, FAILURE_MESSAGE_MAX } from '../src/connectors/sanitize';
import { createGitHubConnector } from '../src/connectors/github';

describe('sanitizeFailureMessage', () => {
  it('replaces control characters and collapses whitespace runs', () => {
    expect(sanitizeFailureMessage('a\r\n\tb\u0000c\u007fd\u2028e')).toBe('a b c d e');
    expect(sanitizeFailureMessage('  lead   and trail  ')).toBe('lead and trail');
  });

  it('truncates to FAILURE_MESSAGE_MAX code points', () => {
    expect(sanitizeFailureMessage('x'.repeat(5000))).toHaveLength(FAILURE_MESSAGE_MAX);
    const emoji = '😀'.repeat(400);
    expect([...sanitizeFailureMessage(emoji)]).toHaveLength(FAILURE_MESSAGE_MAX);
  });

  it('replaces lone surrogates so the result is well-formed', () => {
    const out = sanitizeFailureMessage('bad\uD800tail');
    expect(out.isWellFormed()).toBe(true);
    expect(out).toBe('bad\uFFFDtail');
  });

  it('returns empty for whitespace-only input', () => {
    expect(sanitizeFailureMessage(' \n\t ')).toBe('');
  });

  it('handles a 1 MB message quickly (no regex backtracking)', () => {
    const start = Date.now();
    sanitizeFailureMessage(`${' \n'.repeat(500_000)}end`);
    expect(Date.now() - start).toBeLessThan(1000);
  });
});

describe('GitHub connector failure parsing', () => {
  const realFetch = global.fetch;
  afterEach(() => { global.fetch = realFetch; });

  function mockFetch(impl: () => Promise<Response>) {
    global.fetch = jest.fn(impl) as unknown as typeof fetch;
  }
  const call = (timeoutMs?: number) =>
    createGitHubConnector('test-token', timeoutMs).call('get_issue', { owner: 'o', repo: 'r', number: 1 });

  it('422 keeps the status and uses GitHub\'s JSON message, sanitized and truncated', async () => {
    mockFetch(async () => new Response(
      JSON.stringify({ message: `Validation\nFailed ${'z'.repeat(800)}` }),
      { status: 422, statusText: 'Unprocessable Entity', headers: { 'content-type': 'application/json' } },
    ));
    const r = await call();
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.statusCode).toBe(422);
    expect(r.transient).toBe(false);
    expect(r.message.startsWith('Validation Failed z')).toBe(true);
    expect(r.message).not.toContain('\n');
    expect(r.message.length).toBeLessThanOrEqual(FAILURE_MESSAGE_MAX);
  });

  it('5xx without a JSON body falls back to statusText and is transient', async () => {
    mockFetch(async () => new Response('<html>', { status: 503, statusText: 'Service Unavailable' }));
    const r = await call();
    expect(r).toEqual({ ok: false, transient: true, statusCode: 503, message: 'Service Unavailable' });
  });

  it('empty statusText and no message → "HTTP <status>"', async () => {
    mockFetch(async () => new Response('', { status: 500, statusText: '' }));
    const r = await call();
    expect(r).toEqual({ ok: false, transient: true, statusCode: 500, message: 'HTTP 500' });
  });

  it('timeout → transient, no status, fixed message', async () => {
    mockFetch(() => new Promise<Response>((_resolve, reject) => {
      const err = new Error('This operation was aborted');
      err.name = 'AbortError';
      setTimeout(() => reject(err), 5);
    }));
    const r = await call(1);
    expect(r).toEqual({ ok: false, transient: true, message: 'GitHub request timed out' });
  });

  it('network error → transient, no status, message does not leak internal details', async () => {
    mockFetch(async () => { throw new TypeError('getaddrinfo ENOTFOUND internal-proxy.corp:3128'); });
    const r = await call();
    expect(r).toEqual({ ok: false, transient: true, message: 'GitHub request failed' });
  });
});
