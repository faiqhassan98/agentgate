import { gatewayGate, isDecision, usesGatewayBudget } from './gatewayGate';

const GATEWAY_URL = process.env.GATEWAY_URL ?? 'http://localhost:3000';
const APPROVER_TOKEN = process.env.APPROVER_TOKEN ?? '';
const GATEWAY_TIMEOUT_MS = 5000;

/**
 * Error codes (on fetch's TypeError cause) that prove no connection to the
 * gateway was made, so the request was never sent. Anything else (a socket
 * closed after sending, a reset, an unknown cause) might have reached it.
 */
const NO_CONNECTION_CODES = new Set([
  'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL', 'UND_ERR_CONNECT_TIMEOUT',
]);

function codeOf(e: unknown): string | null {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : null;
}

/**
 * True only if the cause shows the connection was never made. With several
 * addresses tried (IPv6 then IPv4), the cause is an AggregateError: every
 * attempt must have failed to connect.
 */
export function provesNoConnection(err: unknown): boolean {
  const cause = (err as { cause?: unknown } | null)?.cause;
  if (cause instanceof AggregateError && cause.errors.length > 0) {
    return cause.errors.every(e => { const c = codeOf(e); return c !== null && NO_CONNECTION_CODES.has(c); });
  }
  const c = codeOf(cause);
  return c !== null && NO_CONNECTION_CODES.has(c);
}

function proxyError(code: string, status = 502, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ error: code }), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

/** A failure while reading the body: timed out, or the connection dropped part way. */
function bodyErrorCode(err: unknown): string {
  return err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')
    ? 'GATEWAY_TIMEOUT'
    : 'GATEWAY_CONNECTION_LOST';
}

/**
 * Calls the gateway with the UI's approver token, inside the gateway's
 * per-actor limits (lib/gatewayGate.ts). Failures become a status and code the
 * browser can act on:
 * - 429 RATE_LIMITED: the UI's own queue was full or too slow; not sent
 * - 502 GATEWAY_TIMEOUT: no answer in time (the request may have been received)
 * - 502 GATEWAY_UNREACHABLE: no connection was made, so nothing was sent
 * - 502 GATEWAY_CONNECTION_LOST: the connection failed in a way that doesn't
 *   prove that (e.g. it closed after the request went out, or mid-body)
 * The body is read in full before the gate slot is released, so the gateway
 * has finished the request when the next one is let through.
 */
export async function gatewayFetch(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const gated = usesGatewayBudget(path);
  const release = gated ? await gatewayGate().acquire(isDecision(path, init?.method)) : () => {};
  if (release === null) return proxyError('RATE_LIMITED', 429, { 'Retry-After': '1' });
  const url = `${GATEWAY_URL}${path}`;
  try {
    let res: Response;
    try {
      res = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(GATEWAY_TIMEOUT_MS),
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${APPROVER_TOKEN}`,
          ...(init?.headers ?? {}),
        },
        cache: 'no-store',
      });
    } catch (err) {
      if (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
        return proxyError('GATEWAY_TIMEOUT');
      }
      if (err instanceof TypeError) {
        return proxyError(provesNoConnection(err) ? 'GATEWAY_UNREACHABLE' : 'GATEWAY_CONNECTION_LOST');
      }
      throw err;
    }
    let body: ArrayBuffer;
    try {
      body = await res.arrayBuffer();
    } catch (err) {
      return proxyError(bodyErrorCode(err));
    }
    const nullBody = res.status === 204 || res.status === 205 || res.status === 304;
    return new Response(nullBody ? null : body, { status: res.status, statusText: res.statusText, headers: res.headers });
  } finally {
    release();
  }
}
