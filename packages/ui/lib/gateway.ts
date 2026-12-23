const GATEWAY_URL = process.env.GATEWAY_URL ?? 'http://localhost:3000';
const APPROVER_TOKEN = process.env.APPROVER_TOKEN ?? '';
const GATEWAY_TIMEOUT_MS = 5000;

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
      return new Response(JSON.stringify({ error: 'GATEWAY_TIMEOUT' }), {
        status: 502,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (err instanceof TypeError) {
      return new Response(JSON.stringify({ error: 'GATEWAY_UNREACHABLE' }), {
        status: 502,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    throw err;
  }
}
