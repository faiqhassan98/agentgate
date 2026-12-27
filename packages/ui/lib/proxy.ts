import { NextResponse } from 'next/server';

/** Responses from the UI's API routes are never cached by the browser or a proxy. */
export const NO_STORE = { 'Cache-Control': 'no-store' } as const;

export function jsonNoStore(status: number, body: unknown, headers?: Record<string, string>): NextResponse {
  return NextResponse.json(body, { status, headers: { ...headers, ...NO_STORE } });
}

/** A body read that failed part way: timed out, or the connection dropped. */
export function bodyReadErrorCode(err: unknown): string {
  return err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')
    ? 'GATEWAY_TIMEOUT'
    : 'GATEWAY_CONNECTION_LOST';
}

/**
 * Reads a gateway response body safely. gatewayFetch already turns timeouts
 * and failed connections into 502 codes; a body that is cut off or times out
 * while being read becomes 502 GATEWAY_TIMEOUT / GATEWAY_CONNECTION_LOST, and
 * a body that isn't JSON (a proxy's HTML error page) becomes null.
 */
export async function readGatewayJson(res: Response): Promise<{ status: number; body: unknown | null }> {
  let text: string;
  try {
    text = await res.text();
  } catch (err) {
    return { status: 502, body: { error: bodyReadErrorCode(err) } };
  }
  try {
    return { status: res.status, body: text.length ? JSON.parse(text) as unknown : null };
  } catch {
    return { status: res.status, body: null };
  }
}

/**
 * Forwards a gateway JSON response with no-store.
 * - Not JSON → 502 GATEWAY_BAD_RESPONSE.
 * - The gateway's own 401 (it refused the UI's APPROVER_TOKEN) → 502
 *   GATEWAY_AUTH_FAILED, so the browser never mistakes it for the end of
 *   its own session (the UI's 401 UNAUTHENTICATED).
 */
export async function passThroughJson(res: Response): Promise<NextResponse> {
  const { status, body } = await readGatewayJson(res);
  if (body === null) return jsonNoStore(502, { error: 'GATEWAY_BAD_RESPONSE' });
  if (status === 401) return jsonNoStore(502, { error: 'GATEWAY_AUTH_FAILED' });
  // "Try again later": keep the gateway's (or the UI gate's) hint.
  const retryAfter = status === 429 ? res.headers.get('retry-after') : null;
  return jsonNoStore(status, body, retryAfter ? { 'Retry-After': retryAfter } : undefined);
}

/** Request body of a state-changing route; null when it isn't valid JSON. */
export async function readRequestJson(req: Request): Promise<unknown | null> {
  try {
    return await req.json() as unknown;
  } catch {
    return null;
  }
}
