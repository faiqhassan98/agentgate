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

function proxyError(code: string): Response {
  return new Response(JSON.stringify({ error: code }), {
    status: 502,
    headers: { 'Content-Type': 'application/json' },
  });
}

/**
 * Calls the gateway with the UI's approver token. Failures become 502 with a
 * code the browser can act on:
 * - GATEWAY_TIMEOUT: no answer in time (the request may have been received)
 * - GATEWAY_UNREACHABLE: no connection was made, so nothing was sent
 * - GATEWAY_CONNECTION_LOST: the connection failed in a way that doesn't
 *   prove that (e.g. it closed after the request went out)
 */
export async function gatewayFetch(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const url = `${GATEWAY_URL}${path}`;
  try {
    return await fetch(url, {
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
}
