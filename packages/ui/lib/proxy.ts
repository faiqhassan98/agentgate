import { NextResponse } from 'next/server';

/** Responses from these new proxy routes are never cached by the browser or a proxy. */
export const NO_STORE = { 'Cache-Control': 'no-store' } as const;

export function jsonNoStore(status: number, body: unknown): NextResponse {
  return NextResponse.json(body, { status, headers: NO_STORE });
}

/**
 * Reads a gateway response body safely. gatewayFetch already turns timeouts
 * and refused connections into 502 GATEWAY_TIMEOUT / GATEWAY_UNREACHABLE; a
 * body that isn't JSON (a proxy's HTML error page, a truncated reply) becomes
 * null here instead of throwing.
 */
export async function readGatewayJson(res: Response): Promise<{ status: number; body: unknown | null }> {
  const text = await res.text();
  try {
    return { status: res.status, body: text.length ? JSON.parse(text) as unknown : null };
  } catch {
    return { status: res.status, body: null };
  }
}

/** Forwards a gateway JSON response with no-store; non-JSON → 502 GATEWAY_BAD_RESPONSE. */
export async function passThroughJson(res: Response): Promise<NextResponse> {
  const { status, body } = await readGatewayJson(res);
  if (body === null) return jsonNoStore(502, { error: 'GATEWAY_BAD_RESPONSE' });
  return jsonNoStore(status, body);
}
